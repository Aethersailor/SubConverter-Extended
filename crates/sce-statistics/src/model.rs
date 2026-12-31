use std::collections::{BTreeMap, BTreeSet};

pub const MINUTES: u32 = 30 * 24 * 60;
pub const DAYS: u32 = 366;
pub const COUNTRIES: u16 = 26 * 26 + 1;
pub const REGIONS: [&str; 35] = [
    "AH", "BJ", "CQ", "FJ", "GD", "GS", "GX", "GZ", "HA", "HB", "HE", "HI", "HK", "HL", "HN", "JL",
    "JS", "JX", "LN", "MO", "NM", "NX", "QH", "SC", "SD", "SH", "SN", "SX", "TJ", "TW", "XJ", "XZ",
    "YN", "ZJ", "XX",
];
pub const GEO_COUNT: u16 = COUNTRIES + REGIONS.len() as u16;

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Count {
    pub requests: u64,
    pub rules: u64,
}

impl Count {
    fn add(&mut self, other: Self) {
        self.requests = self.requests.saturating_add(other.requests);
        self.rules = self.rules.saturating_add(other.rules);
    }

    fn subtract(&mut self, other: Self) {
        self.requests = self.requests.saturating_sub(other.requests);
        self.rules = self.rules.saturating_sub(other.rules);
    }
}

#[derive(Clone, Default)]
pub struct Totals {
    pub count: Count,
    pub geo: BTreeMap<u16, Count>,
}

impl Totals {
    fn record(&mut self, ids: &[u16], count: Count) {
        self.count.add(count);
        for &id in ids {
            self.geo.entry(id).or_default().add(count);
        }
    }

    fn merge(&mut self, other: &Self) {
        self.count.add(other.count);
        for (&id, &count) in &other.geo {
            self.geo.entry(id).or_default().add(count);
        }
    }

    fn expire(&mut self, other: &Self) {
        self.count.subtract(other.count);
        for (&id, &count) in &other.geo {
            if let Some(entry) = self.geo.get_mut(&id) {
                entry.subtract(count);
                if *entry == Count::default() {
                    self.geo.remove(&id);
                }
            }
        }
    }
}

#[derive(Default, Copy, Clone)]
pub struct Runtime {
    pub first_start: i64,
    pub elapsed: i64,
    pub seen: i64,
    pub stopped: i64,
    pub launches: u64,
}

#[derive(Default, Clone)]
pub struct Bucket {
    pub stamp: i64,
    pub totals: Totals,
}

pub type Buckets = BTreeMap<u32, Bucket>;

// Checkpoints and WAL patches share a payload layout. A patch replaces each
// listed slot, including empty slots marking evictions from the circular buffer.
#[derive(Default)]
pub struct Image {
    pub runtime: Runtime,
    pub lifetime: Totals,
    pub minutes: Buckets,
    pub days: Buckets,
}

impl Image {
    pub fn apply(&mut self, patch: Self) {
        self.runtime = patch.runtime;
        self.lifetime.count = patch.lifetime.count;
        self.lifetime.geo.extend(patch.lifetime.geo);
        for (ring, updates) in [
            (&mut self.minutes, patch.minutes),
            (&mut self.days, patch.days),
        ] {
            for (id, bucket) in updates {
                if bucket.stamp == 0 {
                    ring.remove(&id);
                } else {
                    ring.insert(id, bucket);
                }
            }
        }
    }
}

struct Ring<const N: usize> {
    capacity: u32,
    spans: [i64; N],
    cursor: i64,
    buckets: Buckets,
    dirty: BTreeSet<u32>,
    windows: [Totals; N],
}

impl<const N: usize> Ring<N> {
    fn new(capacity: u32, spans: [i64; N], buckets: Buckets, now: i64) -> Self {
        let cursor = buckets
            .values()
            .map(|b| b.stamp)
            .max()
            .unwrap_or(now)
            .max(now);
        let mut ring = Self {
            capacity,
            spans,
            cursor,
            buckets,
            dirty: BTreeSet::new(),
            windows: std::array::from_fn(|_| Totals::default()),
        };
        ring.buckets.retain(|&index, bucket| {
            if bucket.stamp <= cursor - i64::from(capacity) {
                ring.dirty.insert(index);
                return false;
            }
            for (window, span) in ring.windows.iter_mut().zip(spans) {
                if bucket.stamp <= now && bucket.stamp > now - span {
                    window.merge(&bucket.totals);
                }
            }
            true
        });
        ring
    }

    fn slot(&self, stamp: i64) -> u32 {
        stamp.rem_euclid(i64::from(self.capacity)) as u32
    }

    fn advance(&mut self, now: i64) {
        if now <= self.cursor {
            return;
        }
        if now - self.cursor >= i64::from(self.capacity) {
            self.dirty.extend(self.buckets.keys().copied());
            self.buckets.clear();
            self.windows = std::array::from_fn(|_| Totals::default());
            self.cursor = now;
            return;
        }
        while self.cursor < now {
            self.cursor += 1;
            for (index, span) in self.spans.iter().enumerate() {
                let stamp = self.cursor - span;
                if let Some(bucket) = self.buckets.get(&self.slot(stamp))
                    && bucket.stamp == stamp
                {
                    self.windows[index].expire(&bucket.totals);
                }
            }
            let slot = self.slot(self.cursor);
            if self.buckets.remove(&slot).is_some() {
                self.dirty.insert(slot);
            }
        }
    }

    fn record(&mut self, ids: &[u16], count: Count) {
        let index = self.slot(self.cursor);
        self.dirty.insert(index);
        let bucket = self.buckets.entry(index).or_default();
        bucket.stamp = self.cursor;
        bucket.totals.record(ids, count);
        for window in &mut self.windows {
            window.record(ids, count);
        }
    }

    fn snapshot(&mut self, full: bool) -> Buckets {
        let dirty = std::mem::take(&mut self.dirty);
        if full {
            return self.buckets.clone();
        }
        dirty
            .into_iter()
            .map(|i| (i, self.buckets.get(&i).cloned().unwrap_or_default()))
            .collect()
    }

    // Called only after the process obtains a lock that was busy at startup.
    fn merge_into(&self, saved: &mut Buckets) {
        for (&i, recent) in &self.buckets {
            let prior = saved.entry(i).or_default();
            if recent.stamp > prior.stamp {
                *prior = recent.clone();
            } else if recent.stamp == prior.stamp {
                prior.totals.merge(&recent.totals);
            }
        }
    }
}

pub struct Core {
    started: i64,
    runtime: Runtime,
    revision: u64,
    lifetime: Totals,
    startup: Totals,
    minutes: Ring<4>,
    days: Ring<2>,
    dirty_geo: BTreeSet<u16>,
    pending_start: bool,
    pub stopping: bool,
}

pub struct Dashboard {
    pub now: i64,
    pub started: i64,
    pub runtime: Runtime,
    pub revision: u64,
    pub windows: [Totals; 8],
    pub series: [(i64, Count); 24],
}

impl Core {
    pub fn start(image: Image, now: i64) -> Self {
        let mut runtime = image.runtime;
        if runtime.first_start == 0 {
            runtime.first_start = now;
        }
        runtime.seen = now;
        runtime.stopped = 0;
        runtime.launches = runtime.launches.saturating_add(1);
        Self {
            started: now,
            runtime,
            revision: 1,
            lifetime: image.lifetime,
            startup: Totals::default(),
            minutes: Ring::new(MINUTES, [60, 1440, 10080, 43200], image.minutes, now / 60),
            days: Ring::new(DAYS, [183, 365], image.days, now / 86400),
            dirty_geo: BTreeSet::new(),
            pending_start: true,
            stopping: false,
        }
    }

    pub fn recover(&mut self, mut saved: Image, now: i64) {
        self.minutes.merge_into(&mut saved.minutes);
        self.days.merge_into(&mut saved.days);
        saved.lifetime.merge(&self.startup);
        let mut restored = Self::start(saved, now);
        restored.started = self.started;
        restored.startup = std::mem::take(&mut self.startup);
        restored.revision = self.revision.saturating_add(1);
        restored.stopping = self.stopping;
        *self = restored;
    }

    fn advance(&mut self, now: i64) {
        if now / 60 > self.minutes.cursor || now / 86400 > self.days.cursor {
            self.minutes.advance(now / 60);
            self.days.advance(now / 86400);
            self.revision = self.revision.saturating_add(1);
        }
    }

    pub fn record(&mut self, now: i64, ids: &[u16], rules: u64) {
        if self.stopping {
            return;
        }
        self.advance(now);
        let count = Count { requests: 1, rules };
        self.startup.record(ids, count);
        self.lifetime.record(ids, count);
        self.minutes.record(ids, count);
        self.days.record(ids, count);
        self.dirty_geo.extend(ids);
        self.revision = self.revision.saturating_add(1);
    }

    pub fn dirty(&self) -> bool {
        self.pending_start
            || !self.dirty_geo.is_empty()
            || !self.minutes.dirty.is_empty()
            || !self.days.dirty.is_empty()
    }

    fn runtime(&self, now: i64) -> Runtime {
        let elapsed = self
            .runtime
            .elapsed
            .saturating_add((now - self.started).max(0));
        Runtime {
            elapsed,
            ..self.runtime
        }
    }

    // Dirty markers are drained under the request lock. The writer can then
    // sync without blocking conversions. Any write failure forces a full image.
    pub fn snapshot(&mut self, now: i64, full: bool) -> Image {
        self.runtime.seen = now;
        if self.stopping {
            self.runtime.stopped = now;
        }
        self.pending_start = false;
        let dirty = std::mem::take(&mut self.dirty_geo);
        Image {
            runtime: self.runtime(now),
            lifetime: Totals {
                count: self.lifetime.count,
                geo: if full {
                    self.lifetime.geo.clone()
                } else {
                    dirty
                        .into_iter()
                        .map(|id| (id, self.lifetime.geo[&id]))
                        .collect()
                },
            },
            minutes: self.minutes.snapshot(full),
            days: self.days.snapshot(full),
        }
    }

    pub fn dashboard(&mut self, now: i64) -> Dashboard {
        self.advance(now);
        let [hour, day, week, month] = self.minutes.windows.clone();
        let [half, year] = self.days.windows.clone();
        let series = std::array::from_fn(|i| {
            let hour = self.minutes.cursor / 60 - 23 + i as i64;
            let mut count = Count::default();
            for stamp in hour * 60..hour * 60 + 60 {
                if let Some(bucket) = self.minutes.buckets.get(&self.minutes.slot(stamp))
                    && bucket.stamp == stamp
                {
                    count.add(bucket.totals.count);
                }
            }
            (hour.saturating_mul(3600), count)
        });
        Dashboard {
            now,
            started: self.started,
            runtime: self.runtime(now),
            revision: self.revision,
            windows: [
                self.startup.clone(),
                hour,
                day,
                week,
                month,
                half,
                year,
                self.lifetime.clone(),
            ],
            series,
        }
    }
}
