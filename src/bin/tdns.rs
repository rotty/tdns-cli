use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    str::FromStr,
    time::Duration,
};

use anyhow::anyhow;
use clap::Parser;
use data_encoding::BASE64;
use futures::{future, StreamExt};
use hickory_net::NetError;
use hickory_proto::{rr, serialize::binary::DecodeError};
use tokio::runtime::Runtime;

use tdns_cli::{
    query::{self, perform_query, Query},
    record::{RecordSet, RsData},
    tsig,
    update::{monitor_update, perform_update, Expectation, Monitor, Operation, Update},
    util, Backend, TcpBackend, UdpBackend,
};

/// DNS client utilities
#[expect(clippy::large_enum_variant)]
#[derive(clap::Parser)]
enum Tdns {
    /// Update a DNS entry
    Update(UpdateOpt),
    /// Issue DNS queries
    Query(QueryOpt),
}

#[derive(clap::Parser)]
struct CommonOpt {
    /// Specify the recusor to use, including the port number.
    ///
    /// If not specified, the first nameserver specified in `/etc/resolv.conf`
    /// is used.
    #[arg(long)]
    resolver: Option<SocketAddr>,
    /// Use TCP for all DNS requests.
    #[arg(long)]
    tcp: bool,
}

// This is just so that `structopt` does not treat options of this type as
// taking multiple arguments.
type RTypes = Vec<rr::RecordType>;

fn parse_rtypes(s: &str) -> Result<RTypes, DecodeError> {
    let s = s.to_uppercase();
    util::parse_comma_separated(&s)
}

#[derive(clap::Parser)]
struct QueryOpt {
    #[command(flatten)]
    common: CommonOpt,
    #[arg(long = "server", short = 's')]
    server: Option<util::SocketName>,
    entry: rr::Name,
    #[arg(long = "type", short = 't', value_parser = parse_rtypes)]
    record_types: Option<RTypes>,
    #[arg(long = "fmt", short = 'f')]
    display_format: Option<query::DisplayFormat>,
}

impl QueryOpt {
    fn choose_display_format(
        display_format: Option<query::DisplayFormat>,
        query_types: &[rr::RecordType],
    ) -> query::DisplayFormat {
        use query::DisplayFormat;
        use rr::RecordType::*;
        display_format.unwrap_or_else(move || {
            if (query_types.len() == 1 && query_types[0] != ANY)
                || query_types.iter().all(|&rtype| rtype == A || rtype == AAAA)
            {
                DisplayFormat::Short
            } else {
                DisplayFormat::Zone
            }
        })
    }

    fn to_query(&self) -> Query {
        let record_types = self
            .record_types
            .as_ref()
            .map(|cs| cs.to_vec())
            .unwrap_or_else(|| vec![rr::RecordType::A]);
        Query {
            server: self.server.clone(),
            entry: self.entry.clone(),
            display_format: Self::choose_display_format(self.display_format, &record_types),
            record_types,
        }
    }
}

#[derive(clap::Parser)]
struct UpdateOpt {
    #[command(flatten)]
    common: CommonOpt,
    /// Timeout in seconds for how long to wait in total for a successful
    /// update.
    #[arg(long)]
    timeout: Option<u64>,
    #[arg(long)]
    server: Option<util::SocketName>,
    #[arg(long)]
    zone: Option<rr::Name>,
    /// Entry to update and/or monitor.
    entry: rr::Name,
    /// RRset for update and/or monitoring.
    rs_data: Option<RsData>,
    /// TSIG key in NAME:ALGORITHM:BASE64-DATA notation, or just NAME when used
    /// in combination with --key-file.
    #[arg(long)]
    key: Option<String>,
    #[arg(long)]
    key_file: Option<PathBuf>,
    /// Excluded IP addresses.
    #[arg(long)]
    exclude: Vec<IpAddr>,
    /// The TTL for added records.
    #[arg(long)]
    ttl: Option<u32>,
    /// Do not perform the update.
    #[arg(long)]
    no_op: bool,
    /// Delete matching records.
    #[arg(long)]
    delete: bool,
    /// Append records to the zone.
    #[arg(long)]
    append: bool,
    /// Create the specified records.
    ///
    /// Ensures that no records for the added types exist.
    #[arg(long)]
    create: bool,
    /// Do not monitor nameservers for the update.
    #[arg(long)]
    no_wait: bool,
    /// Show informational messages during execution.
    #[arg(long, short)]
    verbose: bool,
    /// The number of seconds to wait between checking.
    #[arg(long)]
    interval: Option<u64>,
    /// Redirect the authorative nameservers.
    ///
    /// This is for testing purposes only; it allows overriding the authorative nameservers for a
    /// given domain. If specified at least once, resolution of NS records and the corresponding IP
    /// addresses will be suppressed completly, and only the mappings given by this option will be
    /// considered.
    #[arg(long, value_parser = parse_ns_map)]
    ns_map: Vec<(rr::Name, Vec<SocketAddr>)>,
}

impl UpdateOpt {
    fn rs_data(&self) -> anyhow::Result<RsData> {
        self.rs_data
            .clone()
            .ok_or_else(|| anyhow!("Missing RS-DATA argument"))
    }

    fn rset(&self) -> anyhow::Result<RecordSet> {
        Ok(RecordSet::new(self.entry.clone(), self.rs_data()?))
    }

    fn operation(&self) -> anyhow::Result<Option<Operation>> {
        let op_flags = &[self.create, self.delete, self.append];
        let operation = match op_flags.iter().filter(|&&flag| flag).count() {
            0 => return Ok(None),
            1 => match op_flags.iter().position(|flag| *flag).unwrap() {
                0 => Operation::Create(self.rset()?),
                1 => match &self.rs_data {
                    Some(rs_data) => {
                        Operation::Delete(RecordSet::new(self.entry.clone(), rs_data.clone()))
                    }
                    None => Operation::DeleteAll(self.entry.clone()),
                },
                2 => Operation::Append(self.rset()?),
                _ => unreachable!(),
            },
            _ => return Err(anyhow!("Conflicting operations specified")),
        };
        Ok(Some(operation))
    }

    fn tsig_key(&self) -> anyhow::Result<Option<tsig::Key>> {
        if let Some(key) = &self.key {
            let parts: Vec<_> = key.split(':').collect();
            match parts.len() {
                1 => {
                    let key_name = parts[0].parse()?;
                    if let Some(file_name) = &self.key_file {
                        Ok(Some(read_key(file_name, Some(&key_name))?))
                    } else {
                        Err(anyhow!("--key-file option required with --key=NAME"))
                    }
                }
                3 => {
                    let (name, algo, data) = (parts[0], parts[1], parts[2]);
                    Ok(Some(tsig::Key::new(
                        name.parse()?,
                        tsig::Algorithm::from_name(&algo.parse()?)?,
                        BASE64.decode(data.as_bytes())?,
                    )))
                }
                _ => Err(anyhow!(
                    "expected NAME or NAME:ALGORITHM:KEY, found {}",
                    key
                )),
            }
        } else if let Some(key_file) = &self.key_file {
            Ok(Some(read_key(key_file, None)?))
        } else {
            Ok(None)
        }
    }

    fn to_update(&self) -> anyhow::Result<Option<Update>> {
        let zone = self.zone.clone().unwrap_or_else(|| self.entry.base_name());
        if self.no_op {
            return Ok(None);
        }
        Ok(Some(Update {
            operation: match self.operation()? {
                Some(operation) => operation,
                None => return Ok(None),
            },
            server: self.server.clone(),
            zone,
            tsig_key: self.tsig_key()?,
            ttl: self.ttl.unwrap_or(3600),
        }))
    }

    fn to_monitor(&self) -> anyhow::Result<Option<Monitor>> {
        let zone = self.zone.clone().unwrap_or_else(|| self.entry.base_name());
        if self.no_wait {
            return Ok(None);
        }
        Ok(Some(Monitor {
            zone,
            entry: self.entry.clone(),
            expectation: match self.operation()? {
                None => Expectation::Is(self.rset()?.rooted()?),
                Some(Operation::Create(rset)) => Expectation::Is(rset.rooted()?),
                Some(Operation::Append(rset)) => Expectation::Contains(rset.rooted()?),
                Some(Operation::Delete(rset)) => {
                    if rset.is_empty() {
                        Expectation::Empty(rset.record_type())
                    } else {
                        Expectation::NotAny(rset.rooted()?)
                    }
                }
                Some(Operation::DeleteAll(_)) => Expectation::Empty(rr::RecordType::ANY),
            },
            exclude: self.exclude.clone(),
            ns_map: if self.ns_map.is_empty() {
                None
            } else {
                Some(self.ns_map.iter().cloned().collect())
            },
            interval: Duration::from_secs(self.interval.unwrap_or(1)),
            timeout: Duration::from_secs(self.timeout.unwrap_or(60)),
            verbose: self.verbose,
        }))
    }
}

/// Reads a TSIG key from a file.
///
/// If `key_name` is `None`, the first key will be returned, otherwise the first
/// key matching `key_name` will be returned. When no matching key was found, or
/// the file could not be parsed, an error will be returned.
fn read_key(path: &Path, key_name: Option<&rr::Name>) -> anyhow::Result<tsig::Key> {
    let file = fs::File::open(path)?;
    let input = BufReader::new(file);
    for line in input.lines() {
        let line = line?;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<_> = line.split(':').collect();
        if parts.len() != 3 {
            return Err(anyhow!(
                "invalid line in key file; expected NAME:ALGORITHM:KEY, found {}",
                line
            ));
        }
        let name = parts[0].parse()?;
        if key_name.is_none() || Some(&name) == key_name {
            let (algo, data) = (parts[1], parts[2]);
            return Ok(tsig::Key::new(
                name,
                tsig::Algorithm::from_name(&algo.parse()?)?,
                BASE64.decode(data.as_bytes())?,
            ));
        }
    }
    if let Some(key_name) = key_name {
        Err(anyhow!("key {} not found in {}", key_name, path.display()))
    } else {
        Err(anyhow!("no key found in {}", path.display()))
    }
}

fn parse_ns_map(arg: &str) -> anyhow::Result<(rr::Name, Vec<SocketAddr>)> {
    let Some(equal_pos) = arg.find('=') else {
        anyhow::bail!("invalid syntax for NS map value: missing equal sign ('='): {arg}");
    };
    let name: rr::Name = arg[..equal_pos].parse()?;
    let addrs = arg[equal_pos + 1..]
        .split(',')
        .map(|addr| SocketAddr::from_str(addr.trim()))
        .collect::<Result<_, _>>()?;
    Ok((name, addrs))
}

fn open_resolver<D: Backend + 'static>(
    mut dns: D,
    addr: Option<SocketAddr>,
) -> Result<D::Resolver, NetError> {
    if let Some(addr) = addr {
        dns.open_resolver(addr)
    } else {
        Ok(dns.open_system_resolver()?)
    }
}

async fn run_update<D: Backend + 'static>(dns: D, opt: UpdateOpt) -> anyhow::Result<()> {
    let resolver = open_resolver(dns.clone(), opt.common.resolver)?;
    if let Some(update) = opt.to_update()? {
        perform_update(dns.clone(), resolver.clone(), update).await?;
    }
    if let Some(monitor) = opt.to_monitor()? {
        monitor_update(dns, resolver, monitor).await?;
    }
    Ok(())
}

async fn run_query<D: Backend + 'static>(dns: D, opt: QueryOpt) -> anyhow::Result<()> {
    let resolver = open_resolver(dns.clone(), opt.common.resolver)?;
    let query = opt.to_query();
    let (n_failed, total) = perform_query(resolver, dns, query.clone())
        .await?
        .fold((0_usize, 0_usize), |(n_failed, total), item| {
            let mut stdout = std::io::stdout();
            let success = match item {
                Ok(records) => {
                    for record in records {
                        query::write_record(&mut stdout, &record, query.display_format).unwrap();
                        stdout.write_all(b"\n").unwrap();
                    }
                    true
                }
                Err(e) => {
                    if e.is_no_records_found() {
                        true
                    } else {
                        eprintln!("error response for query: {}", e);
                        false
                    }
                }
            };
            future::ready((n_failed + if success { 0 } else { 1 }, total + 1))
        })
        .await;
    if n_failed > 0 {
        return Err(anyhow!("{}/{} queries failed", n_failed, total,));
    }
    Ok(())
}

async fn run(tdns: Tdns) -> anyhow::Result<()> {
    match tdns {
        Tdns::Query(opt) => {
            if opt.common.tcp {
                run_query(TcpBackend, opt).await?
            } else {
                run_query(UdpBackend, opt).await?
            }
        }
        Tdns::Update(opt) => {
            if opt.common.tcp {
                run_update(TcpBackend, opt).await?
            } else {
                run_update(UdpBackend, opt).await?
            }
        }
    }
    Ok(())
}

fn main() {
    let runtime = Runtime::new().unwrap();
    let tdns = Tdns::parse();
    let rc = match runtime.block_on(run(tdns)) {
        Ok(_) => 0,
        Err(e) => {
            eprintln!("Error: {}", e);
            1
        }
    };
    std::process::exit(rc);
}
