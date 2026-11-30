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
/// up again, no longer than a query may take, and goes on to the profile's servers if it does
/// not.
pub(crate) async fn holder<'a>(
    mesh: Option<&'a dyn MeshClaims>,
    host: &str,
) -> Option<&'a dyn MeshClaims> {
    let mesh = mesh?;
    let mut claim = mesh.name(host);
    if claim == NameClaim::Unsettled {
        let _ = tokio::time::timeout(DNS_TIMEOUT, mesh.settled()).await;
        claim = mesh.name(host);
    }
    (claim == NameClaim::Yes).then_some(mesh)
}

pub(crate) async fn lookup(
    mesh: &dyn MeshClaims,
    host: &str,
    want_v4: bool,
    want_v6: bool,
) -> io::Result<LookupIps> {
    let ips = |wanted: bool, rtype| async move {
        let query = msg::build_query(host, rtype).filter(|_| wanted)?;
        let answer = ask(mesh, &query).await.ok()?;
        Some(msg::answer_ips(&answer))
    };
    let (v4, v6) = tokio::join!(ips(want_v4, RecordType::A), ips(want_v6, RecordType::AAAA));
    let found = LookupIps {
        v4: v4.unwrap_or_default(),
        v6: v6.unwrap_or_default(),
    };
    match found.is_empty() {
        true => Err(CoreError::IpNotFound(host.to_string()).into()),
        false => Ok(found),
    }
}

impl Resolver {
    pub(crate) async fn mesh_answer(&self, req: &Message) -> Option<io::Result<Message>> {
        let mesh = self.mesh.as_deref()?;
        let mesh = holder(Some(mesh), &msg::msg_domain(req)).await?;
        Some(ask(mesh, req).await)
    }

    pub(crate) async fn mesh_lookup(
        &self,
        host: &str,
        version: IpVersion,
        ipv6: bool,
    ) -> Option<io::Result<LookupIps>> {
        let mesh = holder(self.mesh.as_deref(), host).await?;
        let want_v4 = version != IpVersion::Ipv6;
        let want_v6 = version == IpVersion::Ipv6 || (version != IpVersion::Ipv4 && ipv6);
        Some(lookup(mesh, host, want_v4, want_v6).await)
    }
}

async fn exchange(mesh: &dyn MeshClaims, req: &Message) -> io::Result<Message> {
    decode(&mesh.exchange(&encode(req)?).await?)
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
