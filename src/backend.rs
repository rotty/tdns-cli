/// An abstraction over different ways to do DNS queries.
use std::net::SocketAddr;

use async_trait::async_trait;
use hickory_client::{
    client::{Client, ClientHandle},
    proto::{
        rr, runtime::TokioRuntimeProvider, tcp::TcpClientStream, udp::UdpClientStream,
        xfer::Protocol,
    },
};
use hickory_resolver::{
    config::{NameServerConfig, ResolverConfig},
    lookup, lookup_ip,
    name_server::TokioConnectionProvider,
    proto::ProtoError,
    ResolveError, TokioResolver,
};

pub use tokio::runtime::Runtime;

pub type RuntimeHandle = tokio::runtime::Handle;

type ResolveResult<T> = Result<T, ResolveError>;

#[async_trait]
pub trait Resolver: Clone {
    async fn lookup(
        &self,
        name: rr::Name,
        rtype: rr::RecordType,
    ) -> Result<lookup::Lookup, ResolveError>;
    async fn lookup_ip(&self, host: rr::Name) -> ResolveResult<lookup_ip::LookupIp>;
    async fn lookup_soa(&self, name: rr::Name) -> ResolveResult<lookup::SoaLookup>;
    async fn lookup_ns(&self, name: rr::Name) -> ResolveResult<lookup::NsLookup>;
}

#[async_trait]
impl Resolver for TokioResolver {
    async fn lookup(&self, name: rr::Name, rtype: rr::RecordType) -> ResolveResult<lookup::Lookup> {
        TokioResolver::lookup(self, name, rtype).await
    }

    async fn lookup_ip(&self, host: rr::Name) -> ResolveResult<lookup_ip::LookupIp> {
        TokioResolver::lookup_ip(self, host).await
    }

    async fn lookup_soa(&self, name: rr::Name) -> ResolveResult<lookup::SoaLookup> {
        TokioResolver::soa_lookup(self, name).await
    }

    async fn lookup_ns(&self, name: rr::Name) -> ResolveResult<lookup::NsLookup> {
        TokioResolver::ns_lookup(self, name).await
    }
}

#[async_trait]
pub trait Backend: Clone {
    type Client: ClientHandle;
    type Resolver: Resolver;
    async fn open(
        &mut self,
        runtime: &Runtime,
        addr: SocketAddr,
    ) -> Result<Self::Client, ProtoError>;
    fn open_resolver(&mut self, addr: SocketAddr) -> Self::Resolver;
    fn open_system_resolver(&mut self) -> ResolveResult<Self::Resolver>;
}

#[derive(Debug, Clone)]
pub struct TcpBackend;

#[async_trait]
impl Backend for TcpBackend {
    type Client = Client;
    type Resolver = TokioResolver;

    async fn open(
        &mut self,
        runtime: &Runtime,
        addr: SocketAddr,
    ) -> Result<Self::Client, ProtoError> {
        let provider = TokioRuntimeProvider::new();
        let (stream, sender) = TcpClientStream::new(addr, None, None, provider);
        let (client, bg) = Client::new(stream, sender, None).await?;
        runtime.spawn(bg);
        Ok(client)
    }

    fn open_resolver(&mut self, addr: SocketAddr) -> Self::Resolver {
        make_resolver(addr, Protocol::Tcp)
    }

    fn open_system_resolver(&mut self) -> ResolveResult<Self::Resolver> {
        Ok(TokioResolver::builder_tokio()?.build())
    }
}

#[derive(Debug, Clone)]
pub struct UdpBackend;

#[async_trait]
impl Backend for UdpBackend {
    type Client = Client;
    type Resolver = TokioResolver;

    async fn open(
        &mut self,
        runtime: &Runtime,
        addr: SocketAddr,
    ) -> Result<Self::Client, ProtoError> {
        let provider = TokioRuntimeProvider::new();
        let stream = UdpClientStream::builder(addr, provider).build();
        let (client, bg) = Client::connect(stream).await?;
        runtime.spawn(bg);
        Ok(client)
    }

    fn open_resolver(&mut self, addr: SocketAddr) -> Self::Resolver {
        make_resolver(addr, Protocol::Udp)
    }

    fn open_system_resolver(&mut self) -> ResolveResult<Self::Resolver> {
        Ok(TokioResolver::builder_tokio()?.build())
    }
}

fn make_resolver(addr: SocketAddr, protocol: Protocol) -> TokioResolver {
    let mut config = ResolverConfig::new();
    config.add_name_server(NameServerConfig {
        socket_addr: addr,
        protocol,
        tls_dns_name: None,
        trust_negative_responses: true,
        bind_addr: None,
        http_endpoint: None,
    });
    TokioResolver::builder_with_config(config, TokioConnectionProvider::default()).build()
}
