//! Applying or removing several hooks at once: [`apply_all`] and
//! [`remove_all`] with the other threads of the process stopped,
//! [`apply_batch`] and [`remove_batch`] without stopping them.
//!
//! Every write is made ready before anything changes (and before any thread
//! is stopped), through stubbing's prepared patches, so the writes of each
//! patcher share one lock and one look at the memory map.

use std::ffi::c_void;
use std::ops::Range;
use std::ptr::NonNull;
use std::time::Duration;

use stubbing::arch::x86::iced::{Decoder, DecoderOptions, FlowControl};
use stubbing::arch::{Arch, HostArch};
use stubbing::os::SuspendedThreads;
use stubbing::patch::{Patch, PatchWriter, PreparedPatches, PreparedWrites, ProtectPatcher};

use super::HookKind;
use super::batch_plan::{
    BatchPlan, Changed, Footprint, POINTER_SIZE, PlannedWrite, Written, find_overlap,
};
use crate::error::{HookingError, Result};

/// How many times [`apply_all`] stops the threads looking for a moment when
/// all of them are stopped and none is inside a patched window.
const ATTEMPTS: u32 = 50;

/// How long the threads run between attempts.
const RETRY_DELAY: Duration = Duration::from_millis(1);

/// Writes pointer slots while the threads are stopped.
static POINTER_PATCHER: ProtectPatcher = ProtectPatcher::new();

/// What applying or removing a hook changes, as a batch needs it: what
/// [`HookKind::batch_change`] returns.
///
/// A hook that patches code gives its [`patch`](Self::patch), a hook that
/// swaps a pointer its [`pointer`](Self::pointer). Any other hook is
/// [`separate`](Self::separate): a batch applies it on its own, before the
/// rest, while every thread runs.
#[derive(Debug)]
pub struct BatchChange<'hook>(Change<'hook>);

#[derive(Debug)]
enum Change<'hook> {
    Separate,
    Patch(&'hook mut Patch<'hook>),
    Pointer(PointerChange<'hook>),
}

/// A pointer slot a hook swaps between two functions.
#[derive(Debug)]
struct PointerChange<'hook> {
    slot: NonNull<*const c_void>,
    original: NonNull<c_void>,
    destination: NonNull<c_void>,
    applied: &'hook mut bool,
}

impl PointerChange<'_> {
    /// The bytes of the pointer the slot holds when the hook is applied
    /// (`true`) or not.
    fn held(&self, applied: bool) -> [u8; POINTER_SIZE] {
        let pointer = if applied {
            self.destination
        } else {
            self.original
        };
        (pointer.as_ptr() as usize).to_ne_bytes()
    }
}

impl<'hook> BatchChange<'hook> {
    /// The hook has nothing a batch can write for it: the batch calls its
    /// own [`apply_hook`](HookKind::apply_hook) or
    /// [`remove_hook`](HookKind::remove_hook).
    pub fn separate() -> Self {
        Self(Change::Separate)
    }

    /// The hook is `patch`, applied: the batch applies and removes that.
    pub fn patch<'patcher: 'hook>(patch: &'hook mut Patch<'patcher>) -> Self {
        // SAFETY: only the borrow's view of the patcher's lifetime is
        // shortened. That would matter if a patch borrowing a shorter-lived
        // patcher could be stored through the reference, and a batch only
        // applies and removes the patch it is given.
        let patch = unsafe { &mut *std::ptr::from_mut(patch).cast::<Patch<'hook>>() };
        Self(Change::Patch(patch))
    }

    /// The hook swaps the pointer in `slot` from `original` to
    /// `destination`, and keeps whether it has in `applied`.
    ///
    /// # Safety
    /// `slot` must be a mapped, aligned pointer for as long as the borrow
    /// lasts, and whatever reads it must be able to use either function.
    pub unsafe fn pointer(
        slot: NonNull<*const c_void>,
        original: NonNull<c_void>,
        destination: NonNull<c_void>,
        applied: &'hook mut bool,
    ) -> Self {
        Self(Change::Pointer(PointerChange {
            slot,
            original,
            destination,
            applied,
        }))
    }
}

/// Apply every hook in `hooks` that isn't applied yet, as one step for the
/// rest of the process: the other threads are stopped while the patches are
/// written, so none sees some hooks applied and others not, or a patch half
/// written.
///
/// Everything that allocates, locks or reads the memory map is done before
/// the threads are stopped, so a thread stopped while it holds the
/// allocator's lock (or any other) can't block this.
///
/// It fails, changing nothing, when it can't be sure of that one step:
///
/// - A thread stopped part-way into the bytes a hook overwrites would resume
///   mid-instruction, so when one is, the threads run on for a moment and
///   are stopped again; after 50 tries this fails with
///   [`HookingError::ThreadInPatchedCode`].
/// - A thread that couldn't be stopped (one that blocks the suspending
///   signal, on Linux) may be anywhere: after the same 50 tries this fails
///   with [`HookingError::ThreadsNotStopped`].
/// - A `call` inside the bytes a hook overwrites returns into them, and a
///   thread inside the called function can't be seen from its instruction
///   pointer: such a hook is refused with
///   [`HookingError::CallInPatchedCode`].
/// - Code or a pointer that no longer holds what the hook expects fails
///   with [`HookingError::PatchChanged`] or [`HookingError::SlotChanged`].
///
/// [`apply_batch`] applies the same hooks without stopping threads, for
/// when one of those rules it out.
///
/// Give it one hook per function, or per slot. Two that change the same bytes
/// are both made for what is there without the other, so the call fails with
/// one of those last two errors before anything is written. Apply them one
/// after the other instead (see
/// [several hooks on one function](crate#several-hooks-on-one-function)).
///
/// A hook that gives no [`BatchChange`] of its own is applied before the
/// threads are stopped, and removed again if the rest fails.
///
/// ```no_run
/// use hooking::{Hook, HookKind, MiniHook};
/// # let a = std::ptr::NonNull::<std::ffi::c_void>::dangling();
/// # let (b, hook_a, hook_b) = (a, a, a);
/// let mut first = unsafe { Hook::create(a, hook_a) }.unwrap();
/// let mut second = unsafe { MiniHook::create(b, hook_b) }.unwrap();
/// unsafe { hooking::apply_all(&mut [&mut first, &mut second]) }.unwrap();
/// // ...
/// unsafe { hooking::remove_all(&mut [&mut first, &mut second]) }.unwrap();
/// ```
///
/// # Safety
/// As for [`HookKind::apply_hook`], for every hook. A custom
/// [`PatchWriter`] that allocates or locks when its prepared writes are
/// committed can wait forever for a stopped thread; the built-in ones don't.
pub unsafe fn apply_all(hooks: &mut [&mut dyn HookKind]) -> Result<()> {
    unsafe { change(hooks, true, true) }
}

/// Remove every applied hook in `hooks`, with the other threads stopped
/// while the original bytes are written back, so none sees some hooks
/// removed and others not. Prepared and checked as [`apply_all`] is; when
/// something else has changed the code or pointer of one since, the call
/// fails and every hook stays applied.
///
/// Hooks in `hooks` that are on one function (or slot) are taken off from the
/// last applied to the first, whatever order they are given in. A hook over
/// one of them that isn't in `hooks` is something else, and the call fails.
///
/// A hook that gives no [`BatchChange`] of its own is removed before all
/// that, on its own.
///
/// # Safety
/// As for [`HookKind::remove_hook`], for every hook, and as for the stopped
/// threads in [`apply_all`].
pub unsafe fn remove_all(hooks: &mut [&mut dyn HookKind]) -> Result<()> {
    unsafe { change(hooks, false, true) }
}

/// Apply every hook in `hooks` that isn't applied yet without stopping any
/// thread: the patches of each patcher are prepared together (one lock, one
/// look at the memory map) and nothing is written until all are ready. Each
/// hook is still applied whole, as [`HookKind::apply_hook`] applies it, but
/// a thread may see some applied before others.
///
/// If a hook fails to apply, the hooks this call already applied are
/// removed again before the error is returned. As for [`apply_all`], two hooks
/// that change the same bytes are refused with nothing written.
///
/// ```no_run
/// use hooking::{Hook, HookKind};
/// # let a = std::ptr::NonNull::<std::ffi::c_void>::dangling();
/// # let hook_a = a;
/// let mut hooks: Vec<Hook> = Vec::new();
/// # hooks.push(unsafe { Hook::create(a, hook_a) }.unwrap());
/// let mut every: Vec<&mut dyn HookKind> =
///     hooks.iter_mut().map(|hook| hook as &mut dyn HookKind).collect();
/// unsafe { hooking::apply_batch(&mut every) }.unwrap();
/// ```
///
/// # Safety
/// As for [`HookKind::apply_hook`], for every hook.
pub unsafe fn apply_batch(hooks: &mut [&mut dyn HookKind]) -> Result<()> {
    unsafe { change(hooks, true, false) }
}

/// Remove every applied hook in `hooks` without stopping any thread, as
/// [`apply_batch`] applies them, and in the order [`remove_all`] takes hooks on
/// one function off in. When something else has changed the code or pointer
/// of one, every hook stays applied, as for [`remove_all`]. If a hook fails to
/// be removed for another reason, the rest are still removed and the first
/// error is returned.
///
/// # Safety
/// As for [`HookKind::remove_hook`], for every hook.
pub unsafe fn remove_batch(hooks: &mut [&mut dyn HookKind]) -> Result<()> {
    unsafe { change(hooks, false, false) }
}

/// Bring every hook in `hooks` to `applying`.
unsafe fn change(
    hooks: &mut [&mut dyn HookKind],
    applying: bool,
    stop_threads: bool,
) -> Result<()> {
    if applying {
        refuse_overlaps(hooks)?;
    }
    // The hooks a batch can't write for change themselves first, while every
    // thread runs.
    let mut changed_separately = Vec::new();
    let mut first_error = None;
    for (index, hook) in hooks.iter_mut().enumerate() {
        if hook.is_applied() == applying || !matches!(hook.batch_change().0, Change::Separate) {
            continue;
        }
        match unsafe { change_alone(*hook, applying) } {
            Ok(()) => changed_separately.push(index),
            Err(error) if applying => {
                unsafe { remove_again(hooks, &changed_separately) };
                return Err(error);
            }
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
    }

    let written =
        unsafe { change_together(hooks, applying, stop_threads, &mut changed_separately) };
    match written {
        Err(error) if applying => {
            unsafe { remove_again(hooks, &changed_separately) };
            Err(error)
        }
        Err(error) => Err(first_error.unwrap_or(error)),
        Ok(()) => first_error.map_or(Ok(()), Err),
    }
}

/// Have `hook` apply or remove itself.
unsafe fn change_alone(hook: &mut dyn HookKind, applying: bool) -> Result<()> {
    unsafe {
        if applying {
            hook.apply_hook()
        } else {
            hook.remove_hook()
        }
    }
}

/// Remove the hooks at `indices`, which a failed apply had applied.
unsafe fn remove_again(hooks: &mut [&mut dyn HookKind], indices: &[usize]) {
    for &index in indices.iter().rev() {
        let _ = unsafe { hooks[index].remove_hook() };
    }
}

/// Refuse two hooks to apply that change the same bytes: both were made for
/// what is there now, so with one applied the other no longer fits.
fn refuse_overlaps(hooks: &mut [&mut dyn HookKind]) -> Result<()> {
    let mut footprints = Vec::new();
    let mut refusals = Vec::new();
    for hook in hooks.iter_mut().filter(|hook| !hook.is_applied()) {
        let (target, patch_len) = (hook.target().as_ptr() as usize, hook.patch_len());
        let (start, len, slot) = match hook.batch_change().0 {
            Change::Separate => (target, patch_len, None),
            Change::Patch(patch) => (patch.target().as_ptr() as usize, patch.bytes().len(), None),
            Change::Pointer(pointer) => (
                pointer.slot.as_ptr() as usize,
                POINTER_SIZE,
                Some((pointer.original, pointer.destination)),
            ),
        };
        footprints.push(Footprint { start, len });
        refusals.push((start, slot));
    }
    let Some(later) = find_overlap(&footprints) else {
        return Ok(());
    };
    Err(match refusals[later] {
        (address, None) => HookingError::PatchChanged { address },
        (slot, Some((original, _))) => {
            // What the slot would hold by then.
            let found = refusals[..later]
                .iter()
                .rev()
                .filter(|(address, _)| *address == slot)
                .find_map(|(_, pointers)| pointers.map(|(_, destination)| destination))
                .unwrap_or(original);
            HookingError::SlotChanged {
                slot,
                expected: original.as_ptr() as usize,
                found: found.as_ptr() as usize,
            }
        }
    })
}

/// The hooks of a batch that aren't as they are meant to be yet, but for the
/// separate ones, in the order they are to change.
struct Pending<'hook> {
    plan: BatchPlan,
    /// For each write of the plan, what makes it.
    changes: Vec<Change<'hook>>,
}

impl<'hook> Pending<'hook> {
    /// Fails if memory no longer holds what the hooks expect. Leaves pointers
    /// out unless `with_pointers`.
    unsafe fn gather(
        hooks: &'hook mut [&mut dyn HookKind],
        applying: bool,
        with_pointers: bool,
    ) -> Result<Self> {
        let mut writes = Vec::new();
        let mut by_hook: Vec<Option<Change<'hook>>> = Vec::new();
        for (hook_index, hook) in hooks.iter_mut().enumerate() {
            by_hook.push(None);
            if hook.is_applied() == applying {
                continue;
            }
            let change = hook.batch_change().0;
            let (written, address, original, applied) = match &change {
                Change::Patch(patch) => (
                    Written::Code,
                    patch.target(),
                    patch.original().to_vec(),
                    patch.bytes().to_vec(),
                ),
                Change::Pointer(pointer) if with_pointers => (
                    Written::Slot,
                    pointer.slot.cast(),
                    pointer.held(false).to_vec(),
                    pointer.held(true).to_vec(),
                ),
                Change::Pointer(_) | Change::Separate => continue,
            };
            let (replaced, left) = if applying {
                (original, applied)
            } else {
                (applied, original)
            };
            writes.push(PlannedWrite {
                hook_index,
                written,
                address,
                replaced,
                left,
            });
            by_hook[hook_index] = Some(change);
        }
        let plan = if applying {
            BatchPlan::applying(writes)
        } else {
            // SAFETY: the targets of applied hooks are mapped.
            unsafe { BatchPlan::removing(writes)? }
        };
        // SAFETY: as above, and for hooks to apply it is the caller's promise.
        if let Some(changed) = unsafe { plan.find_changed() } {
            return Err(changed.into());
        }
        let changes = plan
            .writes()
            .iter()
            .filter_map(|write| by_hook[write.hook_index].take())
            .collect();
        Ok(Self { plan, changes })
    }
}

/// Bring the hooks a batch writes for to `applying`. Those that changed
/// themselves are added to `changed_separately`.
unsafe fn change_together(
    hooks: &mut [&mut dyn HookKind],
    applying: bool,
    stop_threads: bool,
    changed_separately: &mut Vec<usize>,
) -> Result<()> {
    let pending = unsafe { Pending::gather(hooks, applying, true)? };
    if stop_threads {
        return unsafe { change_prepared(pending, applying, true) };
    }
    // Each pointer is swapped by its hook when no thread is stopped: that
    // swap is atomic, and a prepared write isn't.
    let pointers: Vec<usize> = pending
        .plan
        .writes()
        .iter()
        .filter(|write| write.written == Written::Slot)
        .map(|write| write.hook_index)
        .collect();
    drop(pending);
    let mut first_error = None;
    for index in pointers {
        match unsafe { change_alone(hooks[index], applying) } {
            Ok(()) => changed_separately.push(index),
            Err(error) if applying => return Err(error),
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
    }
    let patched = unsafe {
        Pending::gather(hooks, applying, false)
            .and_then(|pending| change_prepared(pending, applying, false))
    };
    first_error.map_or(patched, Err)
}

/// Make the writes of `pending`, with the other threads stopped or not.
unsafe fn change_prepared(pending: Pending<'_>, applying: bool, stop_threads: bool) -> Result<()> {
    let Pending { plan, changes } = pending;
    if changes.is_empty() {
        return Ok(());
    }
    // A prepared write can only check what is there before any is made, so
    // the patches under others are prepared apart from them, and committed
    // once those are off.
    let mut patches = Vec::new();
    let mut patches_under_others = Vec::new();
    let mut pointers = Vec::new();
    for (index, change) in changes.into_iter().enumerate() {
        match change {
            Change::Patch(patch) if plan.is_under_another(index) => {
                patches_under_others.push(patch);
            }
            Change::Patch(patch) => patches.push(patch),
            Change::Pointer(pointer) => pointers.push(pointer),
            Change::Separate => {}
        }
    }
    if applying && stop_threads {
        for patch in &patches {
            if has_call_returning_inside(patch.target(), patch.original()) {
                return Err(HookingError::CallInPatchedCode {
                    target: patch.target().as_ptr() as usize,
                });
            }
        }
    }

    let mut prepared = unsafe {
        if applying {
            Patch::prepare_apply_all(patches)?
        } else {
            Patch::prepare_remove_all(patches)?
        }
    };
    let mut prepared_under_others = patches_under_others
        .into_iter()
        .map(|patch| unsafe { Patch::prepare_remove_all([patch]) })
        .collect::<stubbing::mem::Result<Vec<_>>>()?;
    let interior_ranges: Vec<Range<usize>> = std::iter::once(&prepared)
        .chain(&prepared_under_others)
        .flat_map(|prepared| prepared.interior_ranges().iter().cloned())
        .collect();
    let pointer_bytes: Vec<[u8; POINTER_SIZE]> = pointers
        .iter()
        .map(|pointer| pointer.held(applying))
        .collect();
    let pointer_writes = if pointers.is_empty() {
        None
    } else {
        let writes: Vec<(NonNull<u8>, &[u8])> = pointers
            .iter()
            .zip(&pointer_bytes)
            .map(|(pointer, bytes)| (pointer.slot.cast::<u8>(), bytes.as_slice()))
            .collect();
        Some(unsafe { POINTER_PATCHER.prepare(&writes)? })
    };
    let mut writes = Writes {
        plan: &plan,
        patches: &mut prepared,
        patches_under_others: &mut prepared_under_others,
        pointer_writes: pointer_writes.as_ref(),
        pointers: &mut pointers,
        applying,
    };

    if !stop_threads {
        return unsafe { writes.commit() }.map_err(Refusal::into_error);
    }
    let mut last = Attempt::ThreadInside;
    for _ in 0..ATTEMPTS {
        // From here until the threads run again nothing may allocate, lock
        // or read the memory map: a stopped thread may hold what that needs.
        let threads = SuspendedThreads::suspend_others()?;
        let attempt = if threads.not_stopped() > 0 {
            Attempt::NotStopped(threads.not_stopped())
        } else if threads.any_inside(&interior_ranges) {
            Attempt::ThreadInside
        } else {
            Attempt::Committed(unsafe { writes.commit() })
        };
        drop(threads);
        match attempt {
            Attempt::Committed(committed) => return committed.map_err(Refusal::into_error),
            Attempt::NotStopped(_) | Attempt::ThreadInside => last = attempt,
        }
        std::thread::sleep(RETRY_DELAY);
    }
    Err(match last {
        Attempt::NotStopped(count) => HookingError::ThreadsNotStopped { count },
        Attempt::ThreadInside | Attempt::Committed(_) => {
            HookingError::ThreadInPatchedCode { attempts: ATTEMPTS }
        }
    })
}

/// How one stop of the threads went.
enum Attempt {
    /// This many threads kept running.
    NotStopped(usize),
    /// A thread was part-way through bytes about to be replaced.
    ThreadInside,
    Committed(std::result::Result<(), Refusal>),
}

/// Why prepared writes weren't committed. Made while the threads may be
/// stopped, so making it allocates nothing.
enum Refusal {
    Changed(Changed),
    Memory(stubbing::mem::MemoryError),
}

impl Refusal {
    fn into_error(self) -> HookingError {
        match self {
            Refusal::Changed(changed) => changed.into(),
            Refusal::Memory(error) => error.into(),
        }
    }
}

/// Everything a batch writes, made ready.
struct Writes<'w, 'p, 'a> {
    plan: &'w BatchPlan,
    patches: &'w mut PreparedPatches<'p, 'a>,
    /// Patches to remove once those over them are, in that order.
    patches_under_others: &'w mut [PreparedPatches<'p, 'a>],
    pointer_writes: Option<&'w PreparedWrites<'static>>,
    pointers: &'w mut [PointerChange<'p>],
    applying: bool,
}

impl Writes<'_, '_, '_> {
    /// Check that every target still holds what is about to be replaced,
    /// then write. Allocates nothing and takes no lock, for the built-in
    /// patchers.
    unsafe fn commit(&mut self) -> std::result::Result<(), Refusal> {
        if let Some(changed) = unsafe { self.plan.find_changed() } {
            return Err(Refusal::Changed(changed));
        }

        if let Some(pointer_writes) = self.pointer_writes {
            unsafe { pointer_writes.commit() }.map_err(Refusal::Memory)?;
        }
        let mut patched = unsafe { self.patches.commit() }.map_err(Refusal::Memory);
        if patched.is_err() && self.applying {
            // The patches were taken back: so are the pointers.
            if let Some(pointer_writes) = self.pointer_writes {
                for (index, pointer) in self.pointers.iter().enumerate() {
                    let _ = unsafe { pointer_writes.commit_bytes(index, &pointer.held(false)) };
                }
            }
            return patched;
        }
        for pointer in self.pointers.iter_mut() {
            *pointer.applied = self.applying;
        }
        for under in self.patches_under_others.iter_mut() {
            // A patcher may have failed to take off the one over it.
            let removed = match unsafe { under.changed_target() } {
                Some(target) => Err(Refusal::Changed(Changed::Code {
                    address: target.as_ptr() as usize,
                })),
                None => unsafe { under.commit() }.map_err(Refusal::Memory),
            };
            patched = patched.and(removed);
        }
        patched
    }
}

/// Whether `code`, the instructions at `target` a patch replaces, has a
/// `call` that returns into them: a thread inside the called function
/// would return to the middle of the patch.
fn has_call_returning_inside(target: NonNull<u8>, code: &[u8]) -> bool {
    let start = target.as_ptr() as u64;
    let end = start + code.len() as u64;
    Decoder::with_ip(HostArch::BITNESS, code, start, DecoderOptions::NONE)
        .into_iter()
        .any(|instruction| {
            matches!(
                instruction.flow_control(),
                FlowControl::Call | FlowControl::IndirectCall
            ) && !instruction.is_invalid()
                && instruction.next_ip() < end
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at() -> NonNull<u8> {
        NonNull::new(0x1000 as *mut u8).unwrap()
    }

    #[test]
    fn a_call_inside_the_window_is_found() {
        // call +0; nop
        assert!(has_call_returning_inside(at(), &[0xE8, 0, 0, 0, 0, 0x90]));
        // call eax / rax; nop; nop; nop
        assert!(has_call_returning_inside(
            at(),
            &[0xFF, 0xD0, 0x90, 0x90, 0x90]
        ));
    }

    #[test]
    fn a_call_ending_the_window_or_cut_by_it_is_fine() {
        // nop; call +0: returns to the first byte after the window.
        assert!(!has_call_returning_inside(at(), &[0x90, 0xE8, 0, 0, 0, 0]));
        // nop; nop; the first three bytes of a call
        assert!(!has_call_returning_inside(at(), &[0x90, 0x90, 0xE8, 0, 0]));
        // push; nop; nop; nop; nop
        assert!(!has_call_returning_inside(
            at(),
            &[0x50, 0x90, 0x90, 0x90, 0x90]
        ));
    }
}
