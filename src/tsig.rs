/// An implementation of RFC 2845 for `trust-dns`.
use std::{
    fmt,
    time::{SystemTime, SystemTimeError},
};

use hickory_proto::{
    dnssec::DnsSecError,
    op,
    rr::{
        self,
        rdata::{tsig::TsigAlgorithm, TSIG},
    },
    serialize::binary::{BinEncodable, BinEncoder},
    ProtoError,
};
use once_cell::sync::Lazy;

#[derive(Debug)]
pub enum Error {
    Proto(ProtoError),
    DnsSec(DnsSecError),
    SystemTime(SystemTimeError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Error::Proto(e) => write!(f, "{}", e),
            Error::DnsSec(e) => write!(f, "{}", e),
            Error::SystemTime(e) => write!(f, "{}", e),
        }
    }
}

impl std::error::Error for Error {}

impl From<ProtoError> for Error {
    fn from(e: ProtoError) -> Self {
        Error::Proto(e)
    }
}

impl From<DnsSecError> for Error {
    fn from(e: DnsSecError) -> Self {
        Error::DnsSec(e)
    }
}

impl From<SystemTimeError> for Error {
    fn from(e: SystemTimeError) -> Self {
        Error::SystemTime(e)
    }
}

#[derive(Debug, Copy, Clone)]
pub enum Algorithm {
    HmacSha256,
    HmacSha384,
    HmacSha512,
}

impl From<Algorithm> for TsigAlgorithm {
    fn from(value: Algorithm) -> Self {
        match value {
            Algorithm::HmacSha256 => TsigAlgorithm::HmacSha256,
            Algorithm::HmacSha384 => TsigAlgorithm::HmacSha384,
            Algorithm::HmacSha512 => TsigAlgorithm::HmacSha512,
        }
    }
}

struct AlgoNames {
    sha256: rr::Name,
    sha384: rr::Name,
    sha512: rr::Name,
}

static ALGO_NAMES: Lazy<AlgoNames> = Lazy::new(|| AlgoNames {
    // All SHA2-based algorithms are defined in RFC 4635
    sha256: rr::Name::from_ascii("hmac-sha256").unwrap(),
    sha384: rr::Name::from_ascii("hmac-sha384").unwrap(),
    sha512: rr::Name::from_ascii("hmac-sha512").unwrap(),
});

impl Algorithm {
    pub fn as_name(self) -> &'static rr::Name {
        let names = Lazy::force(&ALGO_NAMES);
        use Algorithm::*;
        match self {
            HmacSha256 => &names.sha256,
            HmacSha384 => &names.sha384,
            HmacSha512 => &names.sha512,
        }
    }

    pub fn from_name(name: &rr::Name) -> Result<Algorithm, UnknownAlgorithm> {
        let names = Lazy::force(&ALGO_NAMES);
        use Algorithm::*;
        for (algo_name, algo) in &[
            (&names.sha256, HmacSha256),
            (&names.sha384, HmacSha384),
            (&names.sha512, HmacSha512),
        ] {
            if name == *algo_name {
                return Ok(*algo);
            }
        }
        Err(UnknownAlgorithm {
            name: name.to_string(),
        })
    }
}

#[derive(Debug)]
pub struct UnknownAlgorithm {
    name: String,
}

impl fmt::Display for UnknownAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "unknown algorithm: {}", self.name)
    }
}

impl std::error::Error for UnknownAlgorithm {}

#[derive(Debug, Clone)]
pub struct Key {
    name: rr::Name,
    algorithm: Algorithm,
    secret: Vec<u8>,
}

impl Key {
    pub fn new<T>(name: rr::Name, algorithm: Algorithm, secret: T) -> Self
    where
        T: Into<Vec<u8>>,
    {
        Key {
            name,
            algorithm,
            secret: secret.into(),
        }
    }

    fn tsig_algorithm(&self) -> TsigAlgorithm {
        self.algorithm.into()
    }
}

pub fn add_signature(msg: &mut op::Message, key: &Key) -> Result<(), Error> {
    let unix_time = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)?;
    let record = create_signature(msg, unix_time.as_secs(), key)?;
    msg.add_additional(record);
    Ok(())
}

fn create_signature(msg: &op::Message, time_signed: u64, key: &Key) -> Result<rr::Record, Error> {
    // FIXME: fudge hardcoded
    // See RFC 2845, section 3.4. The "whole and complete message" in wire
    // format, before adding the TSIG RR.
    let fudge = 300;
    let other_data = Vec::new();
    let mac = Vec::new();
    let algo = key.tsig_algorithm();
    let tsig = TSIG::new(
        algo.clone(),
        time_signed,
        fudge,
        mac,
        msg.id,
        None,
        other_data,
    );
    let mut encoded = Vec::new(); // TODO: initial capacity?
    let mut encoder = BinEncoder::new(&mut encoded);
    msg.emit(&mut encoder)?;
    tsig.emit_tsig_for_mac(&mut encoder, &key.name)?;
    let mac = algo.mac_data(&key.secret, &encoded)?;
    let mut record = rr::Record::from_rdata(key.name.clone(), 0, tsig.set_mac(mac));
    record.dns_class = rr::DNSClass::ANY;
    Ok(record.into_record_of_rdata())
}
