//! Statistics v2 uses little-endian integers throughout. The checksum covers
//! the complete envelope except for the checksum field itself.
use std::{collections::BTreeMap, io};

use crate::model::{Bucket, Buckets, Count, DAYS, GEO_COUNT, Image, MINUTES, Runtime, Totals};

pub const CHECKPOINT_LIMIT: usize = 128 * 1024 * 1024;
pub const CHECKPOINT_ENVELOPE: usize = 44;
const PATCH_LIMIT: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Checkpoint,
    Patch,
}

impl Format {
    fn prefix(self) -> &'static [u8] {
        match self {
            Self::Checkpoint => b"SCSTAT2C\x02\0\0\0",
            Self::Patch => b"S2WL\x01\0\0\0",
        }
    }

    fn limit(self) -> usize {
        match self {
            Self::Checkpoint => CHECKPOINT_LIMIT,
            Self::Patch => PATCH_LIMIT,
        }
    }
}

#[derive(Default, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Position {
    pub generation: u64,
    pub sequence: u64,
}

fn checksum(bytes: &[u8]) -> u64 {
    // This offset is specific to the legacy writer.
    bytes.iter().fold(1_469_598_103_934_665_603, |sum, &byte| {
        (sum ^ u64::from(byte)).wrapping_mul(1_099_511_628_211)
    })
}

struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (bytes, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(bytes)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn timestamp(&mut self) -> Option<i64> {
        i64::try_from(self.u64()?).ok()
    }

    fn count(&mut self) -> Option<Count> {
        Some(Count {
            requests: self.u64()?,
            rules: self.u64()?,
        })
    }

    fn totals(&mut self) -> Option<Totals> {
        let count = self.count()?;
        let mut geo = BTreeMap::new();
        let n = self.u32()?;
        if n > u32::from(GEO_COUNT) {
            return None;
        }
        for _ in 0..n {
            let id = self.u16()?;
            if id >= GEO_COUNT || geo.insert(id, self.count()?).is_some() {
                return None;
            }
        }
        Some(Totals { count, geo })
    }

    fn buckets(&mut self, capacity: u32) -> Option<Buckets> {
        let mut buckets = Buckets::new();
        let n = self.u32()?;
        if n > capacity {
            return None;
        }
        for _ in 0..n {
            let index = self.u32()?;
            if index >= capacity || buckets.contains_key(&index) {
                return None;
            }
            let stamp = self.u64()? as i64;
            let mut totals = self.totals()?;
            let bucket = if totals.count == Count::default() {
                Bucket::default()
            } else {
                if stamp <= 0 || stamp % i64::from(capacity) != i64::from(index) {
                    return None;
                }
                totals.geo.retain(|_, count| *count != Count::default());
                Bucket { stamp, totals }
            };
            buckets.insert(index, bucket);
        }
        Some(buckets)
    }

    fn image(&mut self) -> Option<Image> {
        let image = Image {
            runtime: Runtime {
                first_start: self.timestamp()?,
                elapsed: self.timestamp()?,
                seen: self.timestamp()?,
                stopped: self.timestamp()?,
                launches: self.u64()?,
            },
            lifetime: self.totals()?,
            minutes: self.buckets(MINUTES)?,
            days: self.buckets(DAYS)?,
        };
        self.0.is_empty().then_some(image)
    }
}

pub fn decode(bytes: &[u8], format: Format) -> Option<(Position, Image, usize)> {
    let mut input = Input(bytes.strip_prefix(format.prefix())?);
    let pos = Position {
        generation: input.u64()?,
        sequence: input.u64()?,
    };
    let length = match format {
        Format::Checkpoint => usize::try_from(input.u64()?).ok()?,
        Format::Patch => input.u32()? as usize,
    };
    if pos.generation == 0 || length > format.limit() {
        return None;
    }
    let payload = input.take(length)?;
    let end = bytes.len() - input.0.len();
    if input.u64()? != checksum(&bytes[..end])
        || (format == Format::Checkpoint && !input.0.is_empty())
    {
        return None;
    }
    Some((pos, Input(payload).image()?, end + 8))
}

fn put_count(out: &mut Vec<u8>, count: Count) {
    out.extend(count.requests.to_le_bytes());
    out.extend(count.rules.to_le_bytes());
}

fn put_totals(out: &mut Vec<u8>, totals: &Totals) {
    put_count(out, totals.count);
    out.extend((totals.geo.len() as u32).to_le_bytes());
    for (id, count) in &totals.geo {
        out.extend(id.to_le_bytes());
        put_count(out, *count);
    }
}

pub fn encode(pos: Position, image: &Image, format: Format) -> io::Result<Vec<u8>> {
    let mut out = format.prefix().to_vec();
    out.extend(pos.generation.to_le_bytes());
    out.extend(pos.sequence.to_le_bytes());
    let length_offset = out.len();
    let width = if format == Format::Checkpoint { 8 } else { 4 };
    let payload_offset = length_offset + width;
    out.resize(payload_offset, 0);
    let runtime = image.runtime;
    for t in [
        runtime.first_start,
        runtime.elapsed,
        runtime.seen,
        runtime.stopped,
    ] {
        out.extend(t.to_le_bytes());
    }
    out.extend(runtime.launches.to_le_bytes());
    put_totals(&mut out, &image.lifetime);
    for buckets in [&image.minutes, &image.days] {
        out.extend((buckets.len() as u32).to_le_bytes());
        for (index, bucket) in buckets {
            out.extend(index.to_le_bytes());
            out.extend(bucket.stamp.to_le_bytes());
            put_totals(&mut out, &bucket.totals);
            if out.len() - payload_offset > format.limit() {
                return Err(io::Error::other("statistics payload exceeds size limit"));
            }
        }
    }
    let length = (out.len() - payload_offset) as u64;
    out[length_offset..payload_offset].copy_from_slice(&length.to_le_bytes()[..width]);
    out.extend(checksum(&out).to_le_bytes());
    Ok(out)
}
