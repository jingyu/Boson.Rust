// Copyright (c) 2023 -      bosonnetwork.io
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

use log::debug;
use rbtree::RBTree;
use serde::{Deserialize, Serialize};
use std::{
    cell::RefCell,
    cmp::Ordering,
    fmt, fs,
    io::{Error as StdError, ErrorKind},
    path::Path,
    rc::Rc,
    time::SystemTime,
};

use crate::{
    routing::{KBucket, KBucketEntry, Prefix},
    rpc::TargetInfo,
    Result,
};
use boson_api::{EasyHandler, Id};

#[derive(Serialize, Deserialize)]
struct SerdeRoutingTable {
    #[serde(rename = "nodeId")]
    nodeid: Id,
    timestamp: u64,
    entries: Vec<KBucketEntry>,
}

pub(crate) struct RoutingTable {
    nodeid: Id,
    buckets: RefCell<RBTree<Prefix, Rc<RefCell<KBucket>>>>,
    updated: RefCell<SystemTime>,
    saved: RefCell<SystemTime>,
}

impl RoutingTable {
    const _MAX_PERSIST_AGE_MILLIS: u64 = 24 * 60 * 60 * 1000;

    pub(crate) fn new(nodeid: Id) -> Rc<Self> {
        let prefix = Prefix::new();
        let bucket = Rc::new(RefCell::new(KBucket::home_bucket(prefix)));
        let mut bs = RBTree::new();
        bs.insert(prefix, bucket);

        Rc::new(Self {
            nodeid: nodeid,
            buckets: RefCell::new(bs),
            updated: RefCell::new(SystemTime::UNIX_EPOCH),
            saved: RefCell::new(SystemTime::UNIX_EPOCH),
        })
    }

    pub(crate) fn size(self: &Rc<Self>) -> usize {
        self.buckets.borrow().len()
    }

    pub(crate) fn is_home_bucket(self: &Rc<Self>, p: &Prefix) -> bool {
        p.is_prefix_of(&self.nodeid)
    }

    pub(crate) fn nodeid(self: &Rc<Self>) -> &Id {
        &self.nodeid
    }

    pub(crate) fn is_empty(self: &Rc<Self>) -> bool {
        self.buckets.borrow().is_empty()
    }

    pub(crate) fn bucket(self: &Rc<Self>, target: &Id) -> Rc<RefCell<KBucket>> {
        self.buckets
            .borrow()
            .iter()
            .find(|(k, _)| k.is_prefix_of(target))
            .map(|(_, v)| v.clone())
            .expect("panic: no bucket found, should never happen")
    }

    pub(crate) fn buckets(self: &Rc<Self>) -> Vec<Rc<RefCell<KBucket>>> {
        self.buckets.borrow().values().cloned().collect()
    }

    pub(crate) fn bucket_entry(self: &Rc<Self>, id: &Id) -> Option<KBucketEntry> {
        self.bucket(id).borrow().entry(Some(id))
    }

    pub(crate) fn random_entry(self: &Rc<Self>) -> Option<KBucketEntry> {
        self.bucket(&Id::random()).borrow().entry(None)
    }

    #[allow(unused)]
    pub(crate) fn contains(self: &Rc<Self>, id: &Id) -> bool {
        self.bucket(id).borrow().contains(id)
    }

    pub(crate) fn number_of_entries(self: &Rc<Self>) -> usize {
        self.buckets
            .borrow()
            .values()
            .map(|v| v.borrow().size())
            .sum()
    }

    pub(crate) fn index_of(buckets: &Vec<Rc<RefCell<KBucket>>>, id: &Id) -> usize {
        let mut low = 0usize;
        let mut high = buckets.len() - 1;
        let mut mid = 0usize;
        let mut cmp = Ordering::Equal;

        while low <= high {
            mid = (low + high) >> 1;
            let prefix = buckets[mid].borrow().prefix().clone();
            cmp = id.cmp(prefix.id());

            match cmp {
                Ordering::Greater => low = mid + 1,
                Ordering::Less => {
                    if mid == 0 {
                        return 0;
                    }
                    high = mid - 1;
                }
                Ordering::Equal => return mid,
            }
        }

        if cmp == Ordering::Less {
            mid.saturating_sub(1)
        } else {
            mid
        }
    }

    pub(crate) fn put(self: &Rc<Self>, entry: KBucketEntry) {
        self._put(entry);
        *self.updated.borrow_mut() = SystemTime::now();
    }

    pub(crate) fn remove(self: &Rc<Self>, id: &Id) -> Option<KBucketEntry> {
        self._remove(id).map(|entry| {
            *self.updated.borrow_mut() = SystemTime::now();
            entry
        })
    }

    pub(crate) fn on_timeout(self: &Rc<Self>, id: &Id) {
        self._on_timeout(id)
    }

    pub(crate) fn on_request_sent(self: &Rc<Self>, id: &Id) {
        self._on_request_sent(id)
    }

    #[allow(unused)]
    pub(crate) fn on_responded(self: &Rc<Self>, id: &Id, rtt: u64) {
        self.bucket(id).borrow_mut().on_responded(id, rtt);
    }

    // The bucket has already been removed from the routing table
    fn _split(self: &Rc<Self>, bucket: Rc<RefCell<KBucket>>) {
        let borrowed = bucket.borrow();
        let prefix = borrowed.prefix();

        let lp = prefix.split_branch(false);
        let hp = prefix.split_branch(true);

        let mut low = KBucket::new(lp, self.is_home_bucket(&lp));
        let mut high = KBucket::new(hp, self.is_home_bucket(&hp));

        for item in borrowed.entries().iter().cloned() {
            match lp.is_prefix_of(item.id()) {
                true => low.put(item),
                false => high.put(item),
            }
        }
        drop(borrowed);

        self.modify(
            vec![bucket],
            vec![Rc::new(RefCell::new(low)), Rc::new(RefCell::new(high))],
        );
    }

    fn modify(
        self: &Rc<Self>,
        to_remove: Vec<Rc<RefCell<KBucket>>>,
        to_add: Vec<Rc<RefCell<KBucket>>>,
    ) {
        for bucket in to_remove {
            let prefix = *bucket.borrow().prefix();
            self.buckets.borrow_mut().remove(&prefix);
        }
        for bucket in to_add {
            let prefix = *bucket.borrow().prefix();
            self.buckets.borrow_mut().insert(prefix, bucket);
        }
    }

    fn _put(self: &Rc<Self>, entry: KBucketEntry) {
        let entry_id = entry.id();
        let mut bucket = self.bucket(entry_id);

        while Self::needs_split(&bucket, &entry) {
            self._split(bucket);
            bucket = self.bucket(entry_id);
        }
        bucket.borrow_mut().put(entry);
    }

    fn needs_split(bucket: &Rc<RefCell<KBucket>>, entry: &KBucketEntry) -> bool {
        let borrowed = bucket.borrow();
        if !borrowed.prefix().is_splittable()
            || !borrowed.is_full()
            || !entry.is_reachable()
            || borrowed.contains(entry.id())
        {
            return false;
        }

        borrowed
            .prefix()
            .split_branch(true)
            .is_prefix_of(entry.id())
    }

    fn _remove(self: &Rc<Self>, id: &Id) -> Option<KBucketEntry> {
        let bucket = self.bucket(id);
        let mut borrow_mut = bucket.borrow_mut();

        let entry = borrow_mut.entry(Some(id));
        let Some(to_remove) = entry else {
            return None;
        };
        borrow_mut._remove_bad_entry(to_remove, true)
    }

    fn _on_timeout(self: &Rc<Self>, id: &Id) {
        self.bucket(id).borrow_mut().on_timeout(id);
    }

    fn _on_request_sent(self: &Rc<Self>, id: &Id) {
        self.bucket(id).borrow_mut().on_request_sent(id);
    }

    //
    // Attempts to merge adjacent sibling buckets when their combined size
    // does not exceed the maximum allowed.
    // This helps reduce fragmentation and maintain efficient bucket structure.
    //
    fn _merge_buckets(self: &Rc<Self>) {
        debug!(
            "Trying to merge buckets({})... ",
            self.buckets.borrow().len()
        );
        let mut idx = 0;
        while idx < self.buckets.borrow().len() {
            let buckets = self
                .buckets
                .borrow()
                .iter()
                .map(|(_, v)| v.clone())
                .collect::<Vec<_>>();

            idx += 1;
            if idx < 1 {
                continue;
            }
            if idx >= buckets.len() {
                break;
            }

            let l = buckets[idx - 1].clone();
            let r = buckets[idx].clone();

            let borrowed_l = l.borrow();
            let borrowed_r = r.borrow();

            if borrowed_l.prefix().is_sibling_of(borrowed_r.prefix()) {
                let effective_sz1 = borrowed_l
                    .entries()
                    .iter()
                    .filter(|e| e.removable_without_replacement())
                    .count();
                let effective_sz2 = borrowed_r
                    .entries()
                    .iter()
                    .filter(|e| e.removable_without_replacement())
                    .count();

                if effective_sz1 + effective_sz2 <= KBucket::MAX_ENTRIES {
                    debug!(
                        "Merging buckets {} and {}...",
                        borrowed_l.prefix(),
                        borrowed_r.prefix()
                    );

                    let prefix = borrowed_l.prefix().parent();
                    let is_home_bucket = self.is_home_bucket(&prefix);
                    let mut new_bucket = KBucket::new(prefix, is_home_bucket);

                    for entry in borrowed_l.entries().iter().cloned() {
                        new_bucket.put(entry);
                    }
                    for entry in borrowed_r.entries().iter().cloned() {
                        new_bucket.put(entry);
                    }

                    self.modify(
                        vec![l.clone(), r.clone()],
                        vec![Rc::new(RefCell::new(new_bucket))],
                    );

                    idx -= 2; // Adjust index to re-check after merge
                }
            }
            debug!(
                "Finished merge buckets({})... ",
                self.buckets.borrow().len()
            );
        }
    }

    pub(crate) fn maintenance(
        self: &Rc<Self>,
        bootstrap_ids: &[Id],
        handler: EasyHandler<Rc<RefCell<KBucket>>>,
    ) {
        self._merge_buckets();
        *self.updated.borrow_mut() = SystemTime::now();

        let buckets = self.buckets.borrow().values().cloned().collect::<Vec<_>>();
        for bucket in buckets {
            let mut borrowed = bucket.borrow_mut();
            borrowed.cleanup(
                &self.nodeid,
                bootstrap_ids,
                EasyHandler::new(move |_entry| {
                    unimplemented!()
                    // TODO: Self::put(&mut locked, _entry);
                }),
            );

            let needs_refreshing = borrowed.needs_refreshing();
            let needs_replacement = borrowed.needs_replacement_ping();
            let prefix = borrowed.prefix().clone();
            drop(borrowed);

            if needs_refreshing || needs_replacement {
                log::debug!("Refreshing bucket {}...", prefix);
                handler.cb(&bucket);
            }
        }
    }

    pub(crate) fn save(self: &Rc<Self>, path: &Path) -> Result<()> {
        if *self.updated.borrow() <= *self.saved.borrow() {
            return Ok(());
        }

        if path.exists() && !path.is_file() {
            return Err(StdError::new(
                ErrorKind::InvalidInput,
                format!("Path {} is not a file", path.display()),
            )
            .into());
        }

        if self.number_of_entries() == 0 {
            if path.exists() {
                fs::remove_file(path)?;
            }
            *self.saved.borrow_mut() = SystemTime::now();
            return Ok(());
        }

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut entries = Vec::with_capacity(self.number_of_entries());
        for item in self.buckets.borrow().values() {
            item.borrow().for_each_entry(|entry| entries.push(entry.clone()));
        }

        let saved = SystemTime::now();
        let persisted = SerdeRoutingTable {
            nodeid: self.nodeid,
            timestamp: boson_api::as_ms!(saved) as u64,
            entries,
        };

        let bytes = serde_cbor::to_vec(&persisted)?;
        let tmp_path = path.with_extension("tmp");
        fs::write(&tmp_path, bytes)?;
        fs::rename(&tmp_path, &path)?;

        *self.saved.borrow_mut() = saved;
        Ok(())
    }

    pub(crate) fn load(self: &Rc<Self>, path: &Path) -> Result<()> {
        const MAX_AGE: u64 = 24 * 60 * 60 * 1000;

        if !path.exists() || !path.is_file() {
            return Ok(());
        }

        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        if bytes.is_empty() {
            return Ok(());
        }

        let rt: SerdeRoutingTable = serde_cbor::from_slice(&bytes)?;
        if rt.nodeid != self.nodeid {
            return Ok(());
        }

        let now = boson_api::as_ms!(SystemTime::now()) as u64;
        if now - rt.timestamp > MAX_AGE {
            return Ok(());
        }

        for item in rt.entries {
            self._put(item);
        }
        Ok(())
    }
}

impl fmt::Display for RoutingTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "nodeId:{}\n", self.nodeid)?;
        write!(
            f,
            "buckets:{}/ entries:{}\n",
            self.buckets.borrow().len(),
            self.buckets
                .borrow()
                .values()
                .map(|v| v.borrow().size())
                .sum::<usize>()
        )?;

        self.buckets.borrow().values().for_each(|v| {
            _ = write!(f, "* {}", v.borrow());
        });
        Ok(())
    }
}
