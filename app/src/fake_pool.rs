//! When the running engine moves to the next block of stand-in addresses ([`compiler::fake_ranges`]). The engine never
//! hands an address to a second name while its block stays (an app still holding it would have its connections routed as
//! the other name), so a block running low is replaced by the next, at most once per [`SPACING`]: a flood of lookups can
//! then only make lookups of new names fail until the next move is due, never move anyone's traffic, and a block comes
//! back only after the seven others.

/// Addresses in one block: all but the network address, the engine's starting point and the broadcast address.
pub const CAPACITY: i32 = (1 << (32 - 18)) - 3;
/// What a block kept in memory, as here, never gives: measured, the engine refuses new names after 13,309 of them, with
/// this many still counted as left.
const UNUSED: i32 = 3_072;
/// Between two moves (ms): each restarts every tunnel.
pub const SPACING: i64 = 600_000;
/// How often the engine is asked how many are left (ms).
pub const EVERY: i64 = 15_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Nothing,
    Rotate,
    Wait,
    Exhausted,
}

/// `remaining`: what the engine can still hand out, negative while it runs none. `since`: milliseconds since the block
/// last changed (a start or a move), none if unknown.
pub fn step(remaining: i32, since: Option<i64>) -> Step {
    let left = remaining - UNUSED;
    if remaining < 0 || 4 * left >= CAPACITY - UNUSED {
        Step::Nothing // a quarter or more left
    } else if since.is_some_and(|s| (0..SPACING).contains(&s)) {
        if left <= 0 { Step::Exhausted } else { Step::Wait }
    } else {
        Step::Rotate
    }
}

/// Milliseconds to the next check after `step` at `since`: [`EVERY`], or less when a low block waits for the spacing,
/// so the move comes as soon as it is due.
pub fn next_check(step: Step, since: Option<i64>) -> i64 {
    match (step, since) {
        (Step::Wait | Step::Exhausted, Some(s)) if s >= 0 => (SPACING - s).clamp(1, EVERY),
        _ => EVERY,
    }
}

/// How long apps wait before try number `n` (0: the first) to connect again after the connection was lost, unless
/// something changes (ms).
pub fn lost_wait(n: usize) -> i64 {
    [5_000, 15_000, 30_000, 60_000, 120_000, 300_000].get(n).copied().unwrap_or(600_000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::{fake_ranges, ipv4};

    #[test]
    fn a_block_holds_16381_addresses() {
        assert_eq!(16_381, CAPACITY);
        for range in fake_ranges() {
            assert_eq!(CAPACITY, (1 << (32 - ipv4(&range).unwrap().1)) - 3, "{range}");
        }
    }

    #[test]
    fn less_than_a_quarter_left_moves_to_the_next_block() {
        let quarter = UNUSED + 3_328; // of the 13,309 it gives: the first count that is still a quarter
        assert_eq!(Step::Nothing, step(quarter, None));
        assert_eq!(Step::Rotate, step(quarter - 1, None));
        assert_eq!(Step::Rotate, step(UNUSED + 1, Some(SPACING * 5)));
        assert_eq!(Step::Rotate, step(UNUSED, Some(SPACING)));
        assert_eq!(Step::Rotate, step(0, Some(SPACING)));
    }

    #[test]
    fn plenty_left_or_no_table_does_nothing() {
        for since in [None, Some(0), Some(SPACING * 9)] {
            assert_eq!(Step::Nothing, step(CAPACITY, since));
            assert_eq!(Step::Nothing, step(-1, since)); // the engine runs none
        }
    }

    #[test]
    fn running_low_again_waits_for_the_spacing() {
        assert_eq!(Step::Wait, step(6_000, Some(0)));
        assert_eq!(Step::Wait, step(UNUSED + 1, Some(SPACING - 1)));
        assert_eq!(Step::Exhausted, step(UNUSED, Some(SPACING - 1)));
        assert_eq!(Step::Exhausted, step(0, Some(SPACING - 1)));
        assert_eq!(Step::Rotate, step(UNUSED + 1, Some(SPACING)));
    }

    /// The time since the block changed can't be trusted then, so the move can't wait forever.
    #[test]
    fn a_clock_that_went_back_doesnt_wait() {
        assert_eq!(Step::Rotate, step(1, Some(-1)));
        assert_eq!(EVERY, next_check(Step::Wait, Some(-1)));
    }

    #[test]
    fn the_next_check_comes_when_the_move_is_due() {
        assert_eq!(EVERY, next_check(Step::Nothing, Some(SPACING - 1)));
        assert_eq!(EVERY, next_check(Step::Rotate, Some(SPACING)));
        assert_eq!(EVERY, next_check(Step::Wait, Some(0)));
        assert_eq!(4_000, next_check(Step::Wait, Some(SPACING - 4_000)));
        assert_eq!(1, next_check(Step::Exhausted, Some(SPACING - 1)));
        assert_eq!(1, next_check(Step::Exhausted, Some(SPACING + 5))); // a slow count: already due
    }

    /// A page that asks for new names without end: blocks change every ten minutes, never sooner, and one comes back
    /// only after the seven others.
    #[test]
    fn a_flood_moves_at_most_once_per_spacing() {
        let (mut now, mut changed, mut block, mut left) = (0_i64, 0_i64, 0, CAPACITY);
        let mut moves = vec![];
        while moves.len() < 9 {
            left = (left - 5_000).max(0);
            let s = step(left, Some(now - changed));
            if s == Step::Rotate {
                block = crate::compiler::next_block(block, false);
                (changed, left) = (now, CAPACITY);
                moves.push((now, block));
            }
            now += next_check(s, Some(now - changed));
        }
        assert!(moves.windows(2).all(|w| w[1].0 - w[0].0 >= SPACING), "{moves:?}");
        assert!(moves.windows(2).all(|w| w[1].0 - w[0].0 <= SPACING + EVERY), "{moves:?}");
        for (k, (_, b)) in moves.iter().enumerate().skip(7) {
            assert!(moves[k - 7..k].iter().all(|(_, other)| other != b), "{moves:?}");
        }
    }

    #[test]
    fn tries_slow_down_and_never_stop() {
        let waits: Vec<i64> = (0..9).map(lost_wait).collect();
        assert_eq!([5_000, 15_000, 30_000, 60_000, 120_000, 300_000, 600_000, 600_000, 600_000], waits[..]);
        assert_eq!(600_000, lost_wait(usize::MAX));
    }
}
