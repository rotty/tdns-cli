/// An abstraction over different ways to do DNS queries.
use std::net::SocketAddr;

use async_trait::async_trait;
use hickory_net::{
    client::{Client, ClientHandle},
    runtime::TokioRuntimeProvider,
    tcp::TcpClientStream,
    udp::UdpClientStream,
    xfer::Protocol,
    NetError,
};
use hickory_proto::rr;
use hickory_resolver::{
    config::{ConnectionConfig, NameServerConfig, ResolverConfig},
    lookup, lookup_ip, TokioResolver,
};

pub use tokio::runtime::Runtime;

pub type RuntimeHandle = tokio::runtime::Handle;

type ResolveResult<T> = Result<T, NetError>;

#[async_trait]
pub trait Resolver: Clone {
    async fn lookup(&self, name: rr::Name, rtype: rr::RecordType) -> ResolveResult<lookup::Lookup>;
    async fn lookup_ip(&self, host: rr::Name) -> ResolveResult<lookup_ip::LookupIp>;
    async fn lookup_soa(&self, name: rr::Name) -> ResolveResult<lookup::Lookup>;
    async fn lookup_ns(&self, name: rr::Name) -> ResolveResult<lookup::Lookup>;
}

#[async_trait]
impl Resolver for TokioResolver {
    async fn lookup(&self, name: rr::Name, rtype: rr::RecordType) -> ResolveResult<lookup::Lookup> {
        TokioResolver::lookup(self, name, rtype).await
    }

    async fn lookup_ip(&self, host: rr::Name) -> ResolveResult<lookup_ip::LookupIp> {
        TokioResolver::lookup_ip(self, host).await
    }

    async fn lookup_soa(&self, name: rr::Name) -> ResolveResult<lookup::Lookup> {
        TokioResolver::soa_lookup(self, name).await
    }

    async fn lookup_ns(&self, name: rr::Name) -> ResolveResult<lookup::Lookup> {
        TokioResolver::ns_lookup(self, name).await
    }
}

#[async_trait]
pub trait Backend: Clone {
    type Client: ClientHandle;
    type Resolver: Resolver;
    async fn open(&mut self, runtime: &Runtime, addr: SocketAddr)
        -> Result<Self::Client, NetError>;
    fn open_resolver(&mut self, addr: SocketAddr) -> Result<Self::Resolver, NetError>;
    fn open_system_resolver(&mut self) -> ResolveResult<Self::Resolver>;
}

#[derive(Debug, Clone)]
pub struct TcpBackend;

#[async_trait]
impl Backend for TcpBackend {
    type Client = Client<TokioRuntimeProvider>;
    type Resolver = TokioResolver;

    async fn open(
        &mut self,
        runtime: &Runtime,
        addr: SocketAddr,
    ) -> Result<Self::Client, NetError> {
        let provider = TokioRuntimeProvider::new();
        let (stream, sender) = TcpClientStream::new(addr, None, None, provider);
        let (client, bg) = Client::new(stream.await?, sender);
        runtime.spawn(bg);
        Ok(client)
    }

    fn open_resolver(&mut self, addr: SocketAddr) -> Result<Self::Resolver, NetError> {
        make_resolver(addr, Protocol::Tcp)
    }

    fn open_system_resolver(&mut self) -> ResolveResult<Self::Resolver> {
        TokioResolver::builder_tokio()?.build()
    }
}

#[derive(Debug, Clone)]
pub struct UdpBackend;

#[async_trait]
impl Backend for UdpBackend {
    type Client = Client<TokioRuntimeProvider>;
    type Resolver = TokioResolver;

    async fn open(
        &mut self,
        runtime: &Runtime,
        addr: SocketAddr,
    ) -> Result<Self::Client, NetError> {
        let provider = TokioRuntimeProvider::new();
        let stream = UdpClientStream::builder(addr, provider).build();
        let (client, bg) = Client::from_sender(stream);
        runtime.spawn(bg);
        Ok(client)
    }

    fn open_resolver(&mut self, addr: SocketAddr) -> Result<Self::Resolver, NetError> {
        make_resolver(addr, Protocol::Udp)
    }

    fn open_system_resolver(&mut self) -> ResolveResult<Self::Resolver> {
        TokioResolver::builder_tokio()?.build()
    }
}

fn make_resolver(addr: SocketAddr, protocol: Protocol) -> Result<TokioResolver, NetError> {
    let mut connection_config = match protocol {
        Protocol::Udp => ConnectionConfig::udp(),
        Protocol::Tcp => ConnectionConfig::tcp(),
        _ => unimplemented!(),
    };
    connection_config.port = addr.port();
    let server_config = NameServerConfig::new(addr.ip(), true, vec![connection_config]);
    let config = ResolverConfig::from_name_servers(vec![server_config]);
    TokioResolver::builder_with_config(config, TokioRuntimeProvider::default()).build()
}
