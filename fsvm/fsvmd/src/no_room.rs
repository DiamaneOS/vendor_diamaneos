// Copyright (C) 2026 DiamaneOS
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! A VM that was refused for want of memory, wherever the refusal came from: the VM manager when it made the VM, or
//! crosvm when the hypervisor refused its start (main.rs start_vm).

use binder::{ExceptionCode, Status};

/// A VM refused for want of memory. fsvmd then ends with EXIT_NO_ROOM and vold waits for room.
#[derive(Debug)]
pub struct NoRoom;

impl std::fmt::Display for NoRoom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no room for the filesystem VM")
    }
}

impl std::error::Error for NoRoom {}

/// The service-specific error the VM manager's createVm returns for a VM it refused for room, a negated ENOSPC
/// (virtmgr vm_pool.rs NO_ROOM_ERROR).
const NO_ROOM_ERROR: i32 = -libc::ENOSPC;

/// The error of a failed createVm: NoRoom when the VM manager refused the VM for room, else `status` itself.
pub fn create_error(status: Status) -> anyhow::Error {
    if status.exception_code() == ExceptionCode::SERVICE_SPECIFIC && status.service_specific_error() == NO_ROOM_ERROR {
        anyhow::Error::new(NoRoom).context(format!("the VM manager refused the VM: {status:?}"))
    } else {
        anyhow::Error::new(status).context("creating the VM")
    }
}

/// Whether `e` says a VM was refused for room.
pub fn is_refused(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.is::<NoRoom>())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The VM manager's refusal for room is NoRoom, so that fsvmd ends with EXIT_NO_ROOM (or answers N for a drive)
    /// and vold waits for room, however the error was wrapped on its way.
    #[test]
    fn the_vm_managers_refusal_for_room_is_no_room() {
        let status = Status::new_service_specific_error_str(-libc::ENOSPC, Some("no room"));
        let e = create_error(status);
        assert!(is_refused(&e));
        let wrapped = e.context("starting the VM");
        assert!(is_refused(&wrapped));
    }

    /// Every other failure stays an ordinary failure, with its tries.
    #[test]
    fn other_failures_are_not_a_refusal_for_room() {
        assert!(!is_refused(&create_error(Status::new_service_specific_error_str(-1, Some("bad config")))));
        assert!(!is_refused(&create_error(Status::new_service_specific_error_str(-libc::ENOMEM, None::<&str>))));
        assert!(!is_refused(&create_error(Status::new_exception_str(ExceptionCode::ILLEGAL_STATE, Some("no")))));
        assert!(!is_refused(&anyhow::anyhow!("the VM ended")));
    }
}
