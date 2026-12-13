use std::{
    collections::HashMap,
    convert::TryFrom,
    fmt,
    net::{IpAddr, SocketAddr},
    rc::Rc,
    time::Duration,
};

use anyhow::anyhow;
use futures::{
    stream::{FuturesUnordered, TryStreamExt},
    StreamExt,
};
use hickory_net::xfer::DnsHandle as _;
use hickory_proto::{
    op::{DnsRequestOptions, Message, Query, ResponseCode},
    rr,
};
use tokio::time::{sleep, timeout};

use crate::{
    record::{RecordSet, RsData},
    tsig, update_message,
    util::{self, SocketName},
    Backend, Resolver, Runtime,
};

#[derive(Debug, Clone)]
pub struct Update {
    pub zone: rr::Name,
    pub server: Option<SocketName>,
    pub operation: Operation,
    pub tsig_key: Option<tsig::Key>,
    pub ttl: u32,
}

impl Update {
    pub fn to_message(&self) -> Result<Message, tsig::Error> {
        let ttl = self.ttl;
        let mut message = match &self.operation {
            Operation::Create(rset) => {
                update_message::create(rset.to_rrset(ttl), self.zone.clone())
            }
            Operation::Append(rset) => {
                update_message::append(rset.to_rrset(ttl), self.zone.clone(), false)
            }
            Operation::Delete(rset) => {
                if rset.is_empty() {
                    let record = rr::Record::update0(rset.name().clone(), ttl, rset.record_type());
                    update_message::delete_rrset(record, self.zone.clone())
                } else {
                    update_message::delete_by_rdata(rset.to_rrset(ttl), self.zone.clone())
                }
            }
            Operation::DeleteAll(name) => {
                update_message::delete_all(name.clone(), self.zone.clone(), rr::DNSClass::IN)
            }
        };
        if let Some(key) = &self.tsig_key {
            tsig::add_signature(&mut message, key)?;
        }
        Ok(message)
    }
}

#[derive(Debug, Clone)]
pub struct Monitor {
    pub zone: rr::Name,
    pub entry: rr::Name,
    pub interval: Duration,
    pub timeout: Duration,
    pub verbose: bool,
    pub exclude: Vec<IpAddr>,
    pub ns_map: Option<HashMap<rr::Name, Vec<SocketAddr>>>,
    pub expectation: Expectation,
}

impl Monitor {
    fn query(&self) -> Query {
        Query::query(self.entry.clone(), self.expectation.record_type())
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum Operation {
    Create(RecordSet),
    Append(RecordSet),
    Delete(RecordSet),
    DeleteAll(rr::Name),
}

impl Operation {
    pub fn create(name: rr::Name, data: RsData) -> Self {
        Operation::Create(RecordSet::new(name, data))
    }

    pub fn delete(name: rr::Name, data: RsData) -> Self {
        Operation::Delete(RecordSet::new(name, data))
    }
}

#[derive(Debug, Clone)]
pub enum Expectation {
    Is(RecordSet),
    Contains(RecordSet),
    Empty(rr::RecordType),
    NotAny(RecordSet),
}

impl Expectation {
    pub fn record_type(&self) -> rr::RecordType {
        match self {
            Expectation::Is(rset) => rset.record_type(),
            Expectation::Contains(rset) => rset.record_type(),
            Expectation::NotAny(rset) => rset.record_type(),
            Expectation::Empty(rtype) => *rtype,
        }
    }

    pub fn satisfied_by(&self, rrs: &[rr::Record]) -> bool {
        match self {
            Expectation::Is(other) => {
                let rset = match RecordSet::try_from(rrs) {
                    Err(_) => return false,
                    Ok(rs) => rs,
                };
                rset == *other
            }
            Expectation::Contains(other) => {
                let rset = match RecordSet::try_from(rrs) {
                    Err(_) => return false,
                    Ok(rs) => rs,
                };
                other.is_subset(&rset)
            }
            Expectation::Empty(_) => rrs.is_empty(),
            Expectation::NotAny(other) => {
                if rrs.is_empty() {
                    return true;
                }
                let rset = match RecordSet::try_from(rrs) {
                    Err(_) => return false,
                    Ok(rs) => rs,
                };
                !other.iter_data().any(|r| rset.contains(&r))
            }
        }
    }
}

impl fmt::Display for Expectation {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Expectation::Is(rset) => write!(f, "expected {}", rset.data()),
            Expectation::Contains(rset) => write!(f, "expected at least {} records", rset.data()),
            Expectation::Empty(rtype) => write!(f, "expected no {} records", rtype),
            Expectation::NotAny(rset) => write!(f, "expected none of {}", rset),
        }
    }
}

pub async fn perform_update<D>(
    runtime: &Runtime,
    mut dns: D,
    resolver: D::Resolver,
    update: Update,
) -> anyhow::Result<()>
where
    D: Backend,
    D::Resolver: 'static,
{
    let message = update.to_message()?;
    let master = if let Some(sockname) = update.server {
        sockname.resolve(resolver, 53).await?
    } else if let Some(soa) = resolver
        .lookup_soa(update.zone.clone())
        .await?
        .answers()
        .iter()
        .find_map(|record| match &record.data {
            rr::RData::SOA(soa) => Some(soa),
            _ => None,
        })
    {
        util::SocketName::HostName(soa.mname.clone(), None)
            .resolve(resolver, 53)
            .await?
    } else {
        return Err(anyhow!("SOA record for {} not found", update.zone));
    };
    let server = dns.open(runtime, master).await?;
    let responses: Vec<_> = server.send(message.into()).try_collect().await?;
    for message in responses {
        if message.response_code != ResponseCode::NoError {
            return Err(anyhow!(
                "update to {master} failed: {}",
                message.response_code
            ));
        }
    }
    Ok(())
}

pub async fn monitor_update<D>(
    runtime: &Runtime,
    dns: D,
    resolver: D::Resolver,
    options: Monitor,
) -> anyhow::Result<()>
where
    D: Backend,
{
    let options = Rc::new(options);
    let authorative = if let Some(ns_map) = &options.ns_map {
        let Some(addrs) = ns_map.get(&options.zone) else {
            anyhow::bail!("nameservers for zone {} not in NS map", options.zone);
        };
        addrs
            .iter()
            .map(|addr| (options.zone.clone(), *addr))
            .collect()
    } else {
        lookup_authorative(resolver.clone(), options.zone.clone(), options.clone()).await?
    };
    match timeout(
        options.timeout,
        poll_for_update(runtime, dns, authorative, Rc::clone(&options)),
    )
    .await?
    {
        Ok(_) => Ok(()),
        Err(_) => Err(anyhow!(
            "timeout; update not complete within {}ms",
            options.timeout.as_millis()
        )),
    }
}

async fn lookup_authorative<R>(
    resolver: R,
    zone: rr::Name,
    options: Rc<Monitor>,
) -> anyhow::Result<Vec<(rr::Name, SocketAddr)>>
where
    R: Resolver,
{
    let authorative: Vec<_> = resolver
        .lookup_ns(zone.clone())
        .await?
        .answers()
        .iter()
        .filter_map(|record| match &record.data {
            rr::RData::NS(ns) => Some(ns.0.clone()),
            _ => None,
        })
        .collect();
    let options_inner = Rc::clone(&options);
    let authorative: FuturesUnordered<_> = authorative
        .into_iter()
        .map(move |server_name| {
            let resolver = resolver.clone();
            let options = Rc::clone(&options_inner);
            async move {
                let ip = resolver
                    .lookup_ip(server_name.clone())
                    .await?
                    .iter()
                    .next()
                    .ok_or_else(|| anyhow!("could not resolve {}", server_name))?;
                if options.exclude.contains(&ip) {
                    return Ok(None);
                }
                Ok(Some((server_name, SocketAddr::new(ip, 53))))
            }
        })
        .collect();
    authorative
        .filter_map(|res: anyhow::Result<_>| async { res.transpose() })
        .try_collect::<Vec<_>>()
        .await
}

async fn poll_for_update<D>(
    runtime: &Runtime,
    dns: D,
    servers: Vec<(rr::Name, SocketAddr)>,
    options: Rc<Monitor>,
) -> anyhow::Result<()>
where
    D: Backend,
{
    let results: FuturesUnordered<_> = servers
        .into_iter()
        .map(move |(server_name, server_addr)| {
            poll_server(
                runtime,
                dns.clone(),
                server_name,
                server_addr,
                Rc::clone(&options),
            )
        })
        .collect();
    results.try_collect::<()>().await?;
    Ok(())
}

async fn poll_server<D>(
    runtime: &Runtime,
    mut dns: D,
    server_name: rr::Name,
    server_addr: SocketAddr,
    options: Rc<Monitor>,
) -> anyhow::Result<()>
where
    D: Backend,
{
    let server = dns.open(runtime, server_addr).await?;
    let server_name = server_name.clone();
    let options = Rc::clone(&options);
    let query = options.query();
    loop {
        if let Ok(responses) = server
            .lookup(query.clone(), DnsRequestOptions::default())
            .try_collect::<Vec<_>>()
            .await
        {
            let answers: Vec<_> = responses
                .into_iter()
                .flat_map(|response| response.into_message().answers)
                .collect();
            let hit = options.expectation.satisfied_by(&answers);
            if options.verbose {
                if hit {
                    println!("{}: match found", server_name);
                } else {
                    let rset = match RecordSet::try_from(&answers[..]) {
                        Ok(rs) => format!("{}", rs.data()),
                        Err(e) => format!("{}", e),
                    };
                    println!(
                        "{}: records not matching: {}, found {}",
                        server_name, options.expectation, rset,
                    );
                }
            }
            if hit {
                return Ok(());
            } else {
                sleep(options.interval).await;
            }
        }
    }
}
