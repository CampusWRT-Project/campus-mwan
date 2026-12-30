//! Keep the actual attachment separate from program lifetime. A missing
//! classic filter may already have had its priority/handle reused by a peer.
use crate::route_sync::{classic_ingress, ifindex};
use aya::programs::{
    tc::{self, SchedClassifierLink},
    SchedClassifier, TcAttachType,
};
use serde_json::{json, Value};

pub(super) struct Hook {
    link: Option<SchedClassifierLink>,
    iface: String,
    index: u32,
    program: u32,
    id: u32,
    priority: Option<u16>,
}

impl Hook {
    pub fn attach(prog: &mut SchedClassifier, iface: &str) -> Result<Self, String> {
        let index = ifindex(iface).ok_or("missing LAN device")?;
        if let Err(e) = tc::qdisc_add_clsact(iface) {
            if e.kind() != std::io::ErrorKind::AlreadyExists {
                eprintln!("campus-mwan: clsact on {iface}: {e}");
            }
        }
        let program = prog.info().map_err(|e| e.to_string())?.id();
        let token = prog
            .attach(iface, TcAttachType::Ingress)
            .map_err(|e| e.to_string())?;
        let link = prog.take_link(token).map_err(|e| e.to_string())?;
        let priority = link.priority().ok();
        let id = if priority.is_some() {
            link.handle().map_err(|e| e.to_string())?
        } else {
            tcx_id(index, program)?
        };
        Ok(Self {
            link: Some(link),
            iface: iface.into(),
            index,
            program,
            id,
            priority,
        })
    }
    pub fn verify(&self, iface: &str) -> Result<Value, String> {
        if ifindex(iface) != Some(self.index) {
            return Err("LAN ifindex changed".into());
        }
        let backend = if let Some(priority) = self.priority {
            if !classic_ingress(iface, self.program, priority, self.id) {
                return Err("classic filter changed".into());
            }
            "classic"
        } else {
            if tcx_id(self.index, self.program)? != self.id {
                return Err("TCX link changed".into());
            }
            "tcx"
        };
        Ok(
            json!({"ifindex":self.index,"program_id":self.program,"link_id":self.id,"priority":self.priority,"backend":backend}),
        )
    }
}

impl Drop for Hook {
    fn drop(&mut self) {
        if self.priority.is_some() && self.verify(&self.iface).is_err() {
            // An Aya netlink link has no fd. Its destructor deletes by handle
            // alone, so disarm it when ownership is no longer verifiable.
            if let Some(link) = self.link.take() {
                std::mem::forget(link);
            }
        }
    }
}

/// UAPI union bpf_attr.query. Aya 0.13's query_tcx omits link_ids. Request
/// both arrays in one syscall so their positions refer to the same revision.
#[repr(C, align(8))]
#[derive(Default)]
struct Query {
    ifindex: u32,
    attach_type: u32,
    query_flags: u32,
    attach_flags: u32,
    prog_ids: u64,
    count: u32,
    pad: u32,
    prog_attach_flags: u64,
    link_ids: u64,
    link_attach_flags: u64,
    revision: u64,
}

fn tcx_id(index: u32, program: u32) -> Result<u32, String> {
    const BPF_PROG_QUERY: u32 = 16;
    const BPF_TCX_INGRESS: u32 = 46;
    let mut programs = [0u32; 64];
    let mut links = [0u32; 64];
    let mut query = Query {
        ifindex: index,
        attach_type: BPF_TCX_INGRESS,
        prog_ids: programs.as_mut_ptr() as u64,
        link_ids: links.as_mut_ptr() as u64,
        count: 64,
        ..Default::default()
    };
    // SAFETY: query follows the fixed Linux UAPI layout. Both output arrays
    // are writable for count elements and stay live until the syscall returns.
    if unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_PROG_QUERY,
            &mut query,
            std::mem::size_of::<Query>(),
        )
    } != 0
    {
        return Err(format!("TCX query: {}", std::io::Error::last_os_error()));
    }
    let mut matches = programs
        .iter()
        .zip(links)
        .take(query.count as usize)
        .filter(|(id, _)| **id == program);
    let (_, link) = matches.next().ok_or("missing TCX program")?;
    if link == 0 || matches.next().is_some() {
        return Err("ambiguous TCX attachment".into());
    }
    Ok(link)
}
