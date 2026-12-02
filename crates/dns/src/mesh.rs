//! Names of a network the device joined. The network's own resolver answers them: they never
//! reach `nameserver-policy` or an upstream, and they get no fake IP, so an address an app
//! keeps, pings or compares is the peer's real one.

use std::io;

use concord_common::mesh::{MeshClaims, NameClaim};
use concord_common::{CoreError, IpVersion, LookupIps};
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::{Name, RecordType};

use crate::client::{decode, encode};
use crate::engine::Resolver;
use crate::msg;
use crate::resolver::DNS_TIMEOUT;

/// The network, when it holds `host`. A name it held when it was last up waits for it to come
/// up again up to `DNS_TIMEOUT`; if claims still have not settled by the deadline, returns
/// `TimedOut` so remembered tailnet names never leak to the profile's upstream servers.
pub(crate) async fn holder<'a>(
    mesh: Option<&'a dyn MeshClaims>,
    host: &str,
) -> io::Result<Option<&'a dyn MeshClaims>> {
    let Some(mesh) = mesh else {
        return Ok(None);
    };
    let deadline = tokio::time::Instant::now() + DNS_TIMEOUT;
    let mut claim = mesh.name(host);
    let mut waited_guarded = false;
    while matches!(claim, NameClaim::Unsettled | NameClaim::Guarded) {
        waited_guarded |= claim == NameClaim::Guarded;
        let timed_out = tokio::select! {
            biased;
            () = tokio::time::sleep_until(deadline) => true,
            () = mesh.settled() => tokio::time::Instant::now() >= deadline,
        };
        if timed_out {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "tailnet DNS claims did not settle before deadline",
            ));
        }
        claim = mesh.name(host);
    }
    match claim {
        NameClaim::Yes => Ok(Some(mesh)),
        NameClaim::No if waited_guarded => Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "tailnet DNS claim was withdrawn during handover",
        )),
        NameClaim::No => Ok(None),
        NameClaim::Unsettled | NameClaim::Guarded => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "tailnet DNS claims did not settle before deadline",
        )),
    }
}

pub(crate) async fn lookup(
    mesh: &dyn MeshClaims,
    host: &str,
    want_v4: bool,
    want_v6: bool,
) -> io::Result<LookupIps> {
    let ips = |wanted: bool, rtype| async move {
        if !wanted {
            return Ok(None);
        }
        let Some(query) = msg::build_query(host, rtype) else {
            return Ok(None);
        };
        let answer = ask(mesh, &query).await?;
        Ok::<_, io::Error>(Some(msg::answer_ips(&answer)))
    };
    let (v4, v6) = tokio::join!(ips(want_v4, RecordType::A), ips(want_v6, RecordType::AAAA));
    let mut err = None;
    let mut found = LookupIps::default();
    match v4 {
        Ok(Some(ips)) => found.v4 = ips,
        Ok(None) => {}
        Err(e) => err = Some(e),
    }
    match v6 {
        Ok(Some(ips)) => found.v6 = ips,
        Ok(None) => {}
        Err(e) => {
            if err.is_none() {
                err = Some(e);
            }
        }
    }
    if !found.is_empty() {
        return Ok(found);
    }
    match err {
        Some(err) => Err(err),
        None => Err(CoreError::IpNotFound(host.to_string()).into()),
    }
}

impl Resolver {
    pub(crate) async fn mesh_answer(&self, req: &Message) -> Option<io::Result<Message>> {
        let mesh = self.mesh.as_deref()?;
        match holder(Some(mesh), &msg::msg_domain(req)).await {
            Ok(Some(mesh)) => Some(ask(mesh, req).await),
            Ok(None) => None,
            Err(err) => Some(Err(err)),
        }
    }

    pub(crate) async fn mesh_lookup(
        &self,
        host: &str,
        version: IpVersion,
        ipv6: bool,
    ) -> Option<io::Result<LookupIps>> {
        let mesh = match holder(self.mesh.as_deref(), host).await {
            Ok(Some(mesh)) => mesh,
            Ok(None) => return None,
            Err(err) => return Some(Err(err)),
        };
        let want_v4 = version != IpVersion::Ipv6;
        let want_v6 = version == IpVersion::Ipv6 || (version != IpVersion::Ipv4 && ipv6);
        Some(lookup(mesh, host, want_v4, want_v6).await)
    }
}

async fn exchange(mesh: &dyn MeshClaims, req: &Message) -> io::Result<Message> {
    let host = msg::msg_domain(req);
    decode(&mesh.answer(&host, &encode(req)?).await?)
}

/// Asks the network's resolver. A single label is asked as each name it stands for, in turn,
/// as sing-box's tailscale transport does (`exchangeWithSearchDomains`): the first answer that
/// is not NXDOMAIN counts, and it goes back under the name that was asked.
async fn ask(mesh: &dyn MeshClaims, req: &Message) -> io::Result<Message> {
    let asked = msg::first_query(req).map(|query| query.name.clone());
    let names = mesh.completions(&msg::msg_domain(req));
    let mut answer = match names.is_empty() {
        true => exchange(mesh, req).await,
        false => Err(io::ErrorKind::NotFound.into()),
    };
    for name in names
        .iter()
        .filter_map(|name| Name::from_ascii(format!("{name}.")).ok())
    {
        let mut completed = req.clone();
        for query in &mut completed.queries {
            query.name = name.clone();
        }
        answer = exchange(mesh, &completed).await.map(|mut answer| {
            answer.queries.clone_from(&req.queries);
            for record in answer
                .answers
                .iter_mut()
                .filter(|record| record.name == name)
            {
                record.name.clone_from(asked.as_ref().unwrap_or(&name));
            }
            answer
        });
        if matches!(&answer, Ok(found) if found.metadata.response_code != ResponseCode::NXDomain) {
            break;
        }
    }
    let mut answer = answer?;
    answer.metadata.id = req.metadata.id;
    Ok(answer)
}
