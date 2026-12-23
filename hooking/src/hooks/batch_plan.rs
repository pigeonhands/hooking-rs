//! What a batch writes, worked out before it writes anything: that no two
//! hooks it applies want the same bytes, and in which order the hooks of one
//! stack come off.

use std::ptr::NonNull;

use crate::error::HookingError;

pub(super) const POINTER_SIZE: usize = size_of::<*const std::ffi::c_void>();

/// What the bytes a hook writes are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Written {
    Code,
    /// A function pointer.
    Slot,
}

/// One hook's write.
#[derive(Debug)]
pub(super) struct PlannedWrite {
    /// The hook's place in the list the batch was given.
    pub(super) hook_index: usize,
    pub(super) written: Written,
    pub(super) address: NonNull<u8>,
    /// The bytes the write replaces.
    pub(super) replaced: Vec<u8>,
    /// The bytes it leaves there, as many.
    pub(super) left: Vec<u8>,
}

impl PlannedWrite {
    fn start(&self) -> usize {
        self.address.as_ptr() as usize
    }

    fn end(&self) -> usize {
        self.start() + self.replaced.len()
    }

    /// The byte this write leaves at `address`, if it writes there.
    fn left_at(&self, address: usize) -> Option<u8> {
        self.left.get(address.checked_sub(self.start())?).copied()
    }

    fn does_the_same_as(&self, other: &Self) -> bool {
        self.address == other.address && self.replaced == other.replaced && self.left == other.left
    }
}

/// Memory that didn't hold what a write was to replace. It is made while the
/// threads may be stopped, so it allocates nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Changed {
    Code {
        address: usize,
    },
    Slot {
        slot: usize,
        expected: usize,
        found: usize,
    },
}

impl Changed {
    /// `found` gives the byte at an address.
    fn of(write: &PlannedWrite, found: impl Fn(usize) -> u8) -> Self {
        let start = write.start();
        match write.written {
            Written::Code => Self::Code { address: start },
            Written::Slot => {
                let expected = std::array::from_fn(|offset| write.replaced[offset]);
                let found = std::array::from_fn(|offset| found(start + offset));
                Self::Slot {
                    slot: start,
                    expected: usize::from_ne_bytes(expected),
                    found: usize::from_ne_bytes(found),
                }
            }
        }
    }
}

impl From<Changed> for HookingError {
    fn from(changed: Changed) -> Self {
        match changed {
            Changed::Code { address } => Self::PatchChanged { address },
            Changed::Slot {
                slot,
                expected,
                found,
            } => Self::SlotChanged {
                slot,
                expected,
                found,
            },
        }
    }
}

/// The bytes a hook changes when it is applied.
#[derive(Clone, Copy, Debug)]
pub(super) struct Footprint {
    pub(super) start: usize,
    pub(super) len: usize,
}

/// The place in `footprints` of one that shares bytes with an earlier one.
pub(super) fn find_overlap(footprints: &[Footprint]) -> Option<usize> {
    let mut by_start: Vec<usize> = (0..footprints.len())
        .filter(|&index| footprints[index].len != 0)
        .collect();
    by_start.sort_by_key(|&index| footprints[index].start);
    // The one reaching furthest so far.
    let mut furthest: Option<usize> = None;
    for index in by_start {
        let end = |index: usize| footprints[index].start + footprints[index].len;
        match furthest {
            Some(reaching) if footprints[index].start < end(reaching) => {
                return Some(index.max(reaching));
            }
            Some(_) | None => furthest = Some(index),
        }
    }
    None
}

/// A batch's writes, in the order they are to be made.
#[derive(Debug, Default)]
pub(super) struct BatchPlan {
    writes: Vec<PlannedWrite>,
    /// For each write, where in `writes` the ones to memory it shares begin.
    /// Those from there up to it are made before it.
    stack_starts: Vec<usize>,
}

impl BatchPlan {
    /// The writes that take hooks off, each after the writes of the hooks
    /// over it. Fails when memory doesn't hold what such an order needs:
    /// something other than these hooks has changed it.
    ///
    /// # Safety
    /// The bytes of every write must be readable.
    pub(super) unsafe fn removing(mut writes: Vec<PlannedWrite>) -> Result<Self, Changed> {
        writes.sort_by_key(PlannedWrite::start);
        let mut plan = Self::default();
        let mut writes = writes.into_iter().peekable();
        while let Some(first) = writes.next() {
            let mut end = first.end();
            let mut stack = vec![first];
            while let Some(next) = writes.next_if(|next| next.start() < end) {
                end = end.max(next.end());
                stack.push(next);
            }
            // SAFETY: the writes of a stack overlap, so between them they
            // cover it all, and they are readable.
            let memory = unsafe { Memory::read(stack[0].address, end - stack[0].start()) };
            let order = RemovalSearch::new(&stack, memory).run()?;
            let stack_start = plan.writes.len();
            let mut stack: Vec<Option<PlannedWrite>> = stack.into_iter().map(Some).collect();
            for index in order {
                plan.writes.extend(stack[index].take());
                plan.stack_starts.push(stack_start);
            }
        }
        Ok(plan)
    }

    /// The writes that apply hooks, no two of which share bytes, in the
    /// order given.
    pub(super) fn applying(writes: Vec<PlannedWrite>) -> Self {
        Self {
            stack_starts: (0..writes.len()).collect(),
            writes,
        }
    }

    pub(super) fn writes(&self) -> &[PlannedWrite] {
        &self.writes
    }

    /// Whether the write at `index` comes after another to the same memory.
    pub(super) fn is_under_another(&self, index: usize) -> bool {
        self.stack_starts[index] < index
    }

    /// The first write that wouldn't replace what it is meant to, were they
    /// all made now. Allocates nothing.
    ///
    /// # Safety
    /// The bytes of every write must be readable.
    pub(super) unsafe fn find_changed(&self) -> Option<Changed> {
        self.writes.iter().enumerate().find_map(|(index, write)| {
            let made_before = &self.writes[self.stack_starts[index]..index];
            // The byte there once the writes before this one are made.
            let found = |address: usize| {
                made_before
                    .iter()
                    .rev()
                    .find_map(|earlier| earlier.left_at(address))
                    // SAFETY: a byte of `write`, which is readable.
                    .unwrap_or_else(|| unsafe { (address as *const u8).read() })
            };
            let start = write.start();
            let unchanged = (start..).zip(&write.replaced);
            unchanged
                .into_iter()
                .any(|(address, &replaced)| found(address) != replaced)
                .then(|| Changed::of(write, found))
        })
    }
}

/// A copy of some memory, to try writes on.
struct Memory {
    start: usize,
    bytes: Vec<u8>,
}

impl Memory {
    /// # Safety
    /// `start..start + len` must be readable.
    unsafe fn read(start: NonNull<u8>, len: usize) -> Self {
        Self {
            start: start.as_ptr() as usize,
            // SAFETY: the caller's.
            bytes: unsafe { std::slice::from_raw_parts(start.as_ptr(), len) }.to_vec(),
        }
    }

    fn at(&mut self, write: &PlannedWrite) -> &mut [u8] {
        &mut self.bytes[write.start() - self.start..write.end() - self.start]
    }
}

/// Looks for an order in which each write of a stack finds what it replaces.
///
/// Nearly always one write at a time does. Two can when two hooks wrote the
/// same bytes (two jumps to one function), and then only one of them may
/// leave the rest a way on, so each is tried.
struct RemovalSearch<'stack> {
    stack: &'stack [PlannedWrite],
    memory: Memory,
    order: Vec<usize>,
    remaining: Vec<usize>,
    /// Where the longest order tried ended, and how long it was.
    furthest: Option<(usize, Changed)>,
}

impl<'stack> RemovalSearch<'stack> {
    fn new(stack: &'stack [PlannedWrite], memory: Memory) -> Self {
        Self {
            stack,
            memory,
            order: Vec::with_capacity(stack.len()),
            remaining: (0..stack.len()).collect(),
            furthest: None,
        }
    }

    fn run(mut self) -> Result<Vec<usize>, Changed> {
        if self.extend() {
            return Ok(self.order);
        }
        let (_, changed) = self.furthest.expect("an order that fails ends somewhere");
        Err(changed)
    }

    /// Whether `order` could be completed with the remaining writes.
    fn extend(&mut self) -> bool {
        let Some(&first) = self.remaining.first() else {
            return true;
        };
        let stack = self.stack;
        for position in 0..self.remaining.len() {
            let index = self.remaining[position];
            let write = &stack[index];
            let tried = self.remaining[..position]
                .iter()
                .any(|&earlier| stack[earlier].does_the_same_as(write));
            if tried || self.memory.at(write) != write.replaced {
                continue;
            }
            self.memory.at(write).copy_from_slice(&write.left);
            self.remaining.remove(position);
            self.order.push(index);
            if self.extend() {
                return true;
            }
            self.order.pop();
            self.remaining.insert(position, index);
            self.memory.at(write).copy_from_slice(&write.replaced);
        }
        let length = self.order.len();
        if self.furthest.is_none_or(|(furthest, _)| furthest < length) {
            let memory = &self.memory;
            let found = |address: usize| memory.bytes[address - memory.start];
            self.furthest = Some((length, Changed::of(&stack[first], found)));
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A write to `memory` at `offset`, of the hook at `hook_index`.
    fn write(
        memory: &mut [u8],
        hook_index: usize,
        offset: usize,
        replaced: &[u8],
        left: &[u8],
    ) -> PlannedWrite {
        assert!(offset + replaced.len() <= memory.len());
        PlannedWrite {
            hook_index,
            written: Written::Code,
            address: NonNull::from(&mut memory[offset]),
            replaced: replaced.to_vec(),
            left: left.to_vec(),
        }
    }

    fn order(plan: &BatchPlan) -> Vec<usize> {
        plan.writes().iter().map(|write| write.hook_index).collect()
    }

    fn footprint(start: usize, len: usize) -> Footprint {
        Footprint { start, len }
    }

    #[test]
    fn the_later_of_two_overlapping_footprints_is_found() {
        assert_eq!(find_overlap(&[]), None);
        assert_eq!(find_overlap(&[footprint(5, 5), footprint(0, 5)]), None);
        assert_eq!(find_overlap(&[footprint(5, 5), footprint(9, 5)]), Some(1));
        assert_eq!(find_overlap(&[footprint(9, 5), footprint(5, 5)]), Some(1));
        // One that holds another, with a third between their starts.
        let within = [footprint(0, 20), footprint(2, 0), footprint(12, 2)];
        assert_eq!(find_overlap(&within), Some(2));
    }

    #[test]
    fn a_stack_comes_off_from_the_top_whatever_the_order_given() {
        let mut memory = *b"ccc-x";
        // `a` is the code, under hooks that wrote `b` and then `c`. The top
        // one is longer.
        let top = write(&mut memory, 0, 0, b"ccc", b"bba");
        let bottom = write(&mut memory, 1, 0, b"bb", b"aa");
        let other = write(&mut memory, 2, 4, b"x", b"y");
        for writes in [vec![top, bottom, other], {
            let top = write(&mut memory, 0, 0, b"ccc", b"bba");
            let bottom = write(&mut memory, 1, 0, b"bb", b"aa");
            let other = write(&mut memory, 2, 4, b"x", b"y");
            vec![other, bottom, top]
        }] {
            let plan = unsafe { BatchPlan::removing(writes) }.unwrap();
            assert_eq!(order(&plan), [0, 1, 2]);
            let under = [0, 1, 2].map(|index| plan.is_under_another(index));
            assert_eq!(under, [false, true, false]);
            assert_eq!(unsafe { plan.find_changed() }, None);
        }
    }

    #[test]
    fn two_hooks_that_wrote_the_same_bytes_are_told_apart() {
        let mut memory = *b"b";
        // From the bottom: a to b, b to c, c to b.
        let writes = vec![
            write(&mut memory, 0, 0, b"b", b"a"),
            write(&mut memory, 1, 0, b"c", b"b"),
            write(&mut memory, 2, 0, b"b", b"c"),
        ];
        let plan = unsafe { BatchPlan::removing(writes) }.unwrap();
        assert_eq!(order(&plan), [2, 1, 0]);
    }

    #[test]
    fn a_stack_with_a_stranger_in_it_is_refused() {
        // Something wrote `s` over the bottom hook's `b`, and the top hook
        // was made over that.
        let mut memory = *b"c";
        let address = memory.as_ptr() as usize;
        let writes = vec![
            write(&mut memory, 0, 0, b"b", b"a"),
            write(&mut memory, 1, 0, b"c", b"s"),
        ];
        let refused = unsafe { BatchPlan::removing(writes) }.unwrap_err();
        assert_eq!(refused, Changed::Code { address });
    }

    #[test]
    fn a_change_under_the_top_hook_is_found_later_too() {
        let mut memory = *b"cz";
        let writes = vec![
            write(&mut memory, 0, 0, b"c", b"b"),
            write(&mut memory, 1, 0, b"bz", b"aa"),
        ];
        let address = writes[1].start();
        let plan = unsafe { BatchPlan::removing(writes) }.unwrap();
        assert_eq!(unsafe { plan.find_changed() }, None);
        // SAFETY: in `memory`, which nothing borrows now.
        unsafe { ((address + 1) as *mut u8).write_volatile(b'!') };
        let changed = unsafe { plan.find_changed() };
        assert_eq!(changed, Some(Changed::Code { address }));
        assert_eq!(std::hint::black_box(&mut memory)[1], b'!');
    }
}
