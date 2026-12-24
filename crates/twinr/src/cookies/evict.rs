use std::time::SystemTime;

use super::{CookiePartitionKey, Priority, Stored, alive, site};

/// Chrome's `CookieMonster` limits: a registrable domain past `DOMAIN_MAX` cookies is purged down
/// to `DOMAIN_MAX - DOMAIN_PURGE`, the jar past `MAX` down to `MAX - PURGE`.
const DOMAIN_MAX: usize = 180;
const DOMAIN_PURGE: usize = 30;
const MAX: usize = 3300;
const PURGE: usize = 300;
/// The most bytes of names and values one registrable domain keeps in one partition.
const PARTITION_BYTES: usize = 10 * 1024;

const QUOTA_LOW: usize = 30;
const QUOTA_MEDIUM: usize = 50;
const QUOTA_HIGH: usize = DOMAIN_MAX - DOMAIN_PURGE - QUOTA_LOW - QUOTA_MEDIUM;

/// The order a crowded domain purges in, each round keeping a priority's quota of its newest
/// cookies and, when it protects secure cookies, every secure cookie of that priority.
const ROUNDS: [(Priority, usize, bool); 6] = [
    (Priority::Low, QUOTA_LOW, true),
    (Priority::Low, QUOTA_LOW, false),
    (Priority::Medium, QUOTA_MEDIUM, true),
    (Priority::High, QUOTA_HIGH, true),
    (Priority::Medium, QUOTA_MEDIUM, false),
    (Priority::High, QUOTA_HIGH, false),
];

/// Purges the registrable domain `home` once it holds more than 180 cookies in no partition: expired cookies
/// first, then Chrome's six rounds down to 150. A jar of 180 or fewer is not searched.
pub(super) fn purge_site(cookies: &mut Vec<Stored>, now: SystemTime, home: &str) {
    if cookies.len() <= DOMAIN_MAX {
        return;
    }
    let in_site =
        |stored: &Stored| stored.cookie.partition_key.is_none() && site(&stored.cookie) == home;
    if cookies.iter().filter(|stored| in_site(stored)).count() <= DOMAIN_MAX {
        return;
    }
    cookies.retain(|stored| !in_site(stored) || alive(&stored.cookie, now));
    let mut order: Vec<usize> = (0..cookies.len())
        .filter(|&index| cookies.get(index).is_some_and(in_site))
        .collect();
    if order.len() <= DOMAIN_MAX {
        return;
    }
    order.sort_by_key(|&index| least_recent(cookies, index));
    let mut goal = order.len() - (DOMAIN_MAX - DOMAIN_PURGE);
    let mut doomed = Vec::new();
    for (priority, quota, protect_secure) in ROUNDS {
        let round = purge_round(
            cookies,
            &mut order,
            (priority, quota),
            (protect_secure, goal),
        );
        goal -= round.len();
        doomed.extend(round);
    }
    remove(cookies, &doomed);
}

/// Purges the registrable domain `home` in the partition `key` once it holds more than 180 cookies
/// or 10 KiB there: expired cookies first, then the least recently used until it fits.
pub(super) fn purge_partition(
    cookies: &mut Vec<Stored>,
    now: SystemTime,
    (home, key): (&str, &CookiePartitionKey),
) {
    let in_site = |stored: &Stored| {
        stored.cookie.partition_key.as_ref() == Some(key) && site(&stored.cookie) == home
    };
    if fits(usage(cookies.iter().filter(|stored| in_site(stored)))) {
        return;
    }
    cookies.retain(|stored| !in_site(stored) || alive(&stored.cookie, now));
    let (mut count, mut bytes) = usage(cookies.iter().filter(|stored| in_site(stored)));
    let mut order: Vec<usize> = (0..cookies.len())
        .filter(|&index| cookies.get(index).is_some_and(in_site))
        .collect();
    order.sort_by_key(|&index| least_recent(cookies, index));
    order.retain(|&index| {
        let drop = !fits((count, bytes));
        if drop {
            count -= 1;
            bytes -= cookies.get(index).map_or(0, size);
        }
        drop
    });
    remove(cookies, &order);
}

const fn fits((count, bytes): (usize, usize)) -> bool {
    count <= DOMAIN_MAX && bytes <= PARTITION_BYTES
}

/// How many cookies there are, and the bytes of their names and values.
fn usage<'a>(cookies: impl Iterator<Item = &'a Stored>) -> (usize, usize) {
    cookies.fold((0, 0), |(count, bytes), stored| {
        (count + 1, bytes + size(stored))
    })
}

const fn size(stored: &Stored) -> usize {
    stored.cookie.name.len() + stored.cookie.value.len()
}

fn purge_round(
    cookies: &[Stored],
    order: &mut Vec<usize>,
    (priority, quota): (Priority, usize),
    (protect_secure, goal): (bool, usize),
) -> Vec<usize> {
    let mut doomed = Vec::new();
    let of_priority = |index: &usize| {
        cookies
            .get(*index)
            .is_some_and(|s| s.cookie.priority == priority)
    };
    let secure = |index: &usize| cookies.get(*index).is_some_and(|s| s.cookie.secure);
    let total = order.iter().filter(|index| of_priority(index)).count();
    if total <= quota {
        return doomed;
    }
    let protected = if protect_secure {
        order
            .iter()
            .filter(|index| of_priority(index) && secure(index))
            .count()
            .max(quota)
    } else {
        quota
    };
    let mut deletable = total - protected;
    let mut removed = 0;
    order.retain(|index| {
        let eligible = of_priority(index) && !(protect_secure && secure(index));
        let drop = eligible && removed < goal && deletable > 0;
        if drop {
            removed += 1;
            deletable -= 1;
            doomed.push(*index);
        }
        !drop
    });
    doomed
}

/// Purges the jar's cookies in no partition, or those in any when `partitioned`, once there are
/// more than 3300: expired cookies first, then down to 3000, non-secure cookies before secure ones,
/// each least recently used first.
///
/// Chrome also spares cookies used in the last 30 days from this purge, and has no such limit for
/// partitioned ones; twinr differs, so the jar never exceeds its limits.
pub(super) fn purge_jar(cookies: &mut Vec<Stored>, now: SystemTime, partitioned: bool) {
    let counts = |stored: &Stored| stored.cookie.partition_key.is_some() == partitioned;
    if cookies.iter().filter(|stored| counts(stored)).count() <= MAX {
        return;
    }
    cookies.retain(|stored| !counts(stored) || alive(&stored.cookie, now));
    let mut order: Vec<usize> = (0..cookies.len())
        .filter(|&index| cookies.get(index).is_some_and(counts))
        .collect();
    if order.len() <= MAX {
        return;
    }
    let goal = order.len() - (MAX - PURGE);
    order.sort_by_key(|&index| {
        let secure = cookies
            .get(index)
            .is_some_and(|stored| stored.cookie.secure);
        (secure, least_recent(cookies, index))
    });
    order.truncate(goal);
    remove(cookies, &order);
}

fn least_recent(
    cookies: &[Stored],
    index: usize,
) -> (Option<SystemTime>, Option<SystemTime>, usize) {
    let stored = cookies.get(index);
    (stored.map(|s| s.accessed), stored.map(|s| s.created), index)
}

fn remove(cookies: &mut Vec<Stored>, doomed: &[usize]) {
    let mut index = 0;
    cookies.retain(|_| {
        index += 1;
        !doomed.contains(&(index - 1))
    });
}

#[cfg(test)]
mod tests;
