//! Packing a `decrypt` batch into request lines of at most 1 MiB, by exact encoded size.

use std::ops::Range;

use tyr_ipc::{DecryptGroup, Id, MAX_LINE_BYTES, decrypt_overhead_len, group_frame_len, item_len};

/// A slice of one caller group, sent as a group of its own with the same item key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    /// The index of the caller's group.
    pub group: usize,
    /// The cipherstrings of the group in this part.
    pub items: Range<usize>,
}

/// Pack `groups` into requests, in order. `None` when one cipherstring cannot fit a line even
/// alone, so nothing is sent. Every group appears in at least one part, so the shape of the
/// answer matches the caller's; the result always has at least one request.
pub fn plan(groups: &[DecryptGroup], id: &Id) -> Option<Vec<Vec<Part>>> {
    let overhead = decrypt_overhead_len(id);
    let mut requests: Vec<Vec<Part>> = Vec::new();
    let mut current: Vec<Part> = Vec::new();
    let mut size = overhead;
    for (index, group) in groups.iter().enumerate() {
        let frame = group_frame_len(group.item_key.as_deref());
        let mut start = 0;
        loop {
            // The comma before this part, when it is not the first of its request.
            let separator = usize::from(!current.is_empty());
            let mut part_size = frame;
            let mut end = start;
            while end < group.items.len() {
                let item = item_len(&group.items[end]) + usize::from(end > start);
                if size + separator + part_size + item > MAX_LINE_BYTES {
                    break;
                }
                part_size += item;
                end += 1;
            }
            if end == start && start < group.items.len() {
                if current.is_empty() {
                    // Not even one item fits in an empty request.
                    return None;
                }
                requests.push(std::mem::take(&mut current));
                size = overhead;
                continue;
            }
            size += separator + part_size;
            current.push(Part {
                group: index,
                items: start..end,
            });
            start = end;
            if start >= group.items.len() {
                break;
            }
            requests.push(std::mem::take(&mut current));
            size = overhead;
        }
    }
    if !current.is_empty() || requests.is_empty() {
        requests.push(current);
    }
    Some(requests)
}

#[cfg(test)]
mod tests {
    use tyr_ipc::encode_decrypt;

    use super::*;

    fn group(key: Option<&str>, items: usize, len: usize) -> DecryptGroup {
        DecryptGroup {
            item_key: key.map(str::to_owned),
            items: (0..items).map(|n| format!("{n:0len$}")).collect(),
        }
    }

    fn lines(groups: &[DecryptGroup], plan: &[Vec<Part>]) -> Vec<usize> {
        plan.iter()
            .enumerate()
            .map(|(n, request)| {
                let parts: Vec<DecryptGroup> = request
                    .iter()
                    .map(|part| DecryptGroup {
                        item_key: groups[part.group].item_key.clone(),
                        items: groups[part.group].items[part.items.clone()].to_vec(),
                    })
                    .collect();
                let id = Id::Int(i64::try_from(n).unwrap() + 1);
                encode_decrypt(&id, &parts).unwrap().len()
            })
            .collect()
    }

    #[test]
    fn a_small_batch_is_one_request() {
        let groups = vec![group(None, 3, 10), group(Some("2.k|k|k"), 2, 10)];
        let plan = plan(&groups, &Id::Int(1)).unwrap();
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].len(), 2);
    }

    #[test]
    fn an_empty_batch_is_one_empty_request() {
        assert_eq!(plan(&[], &Id::Int(1)).unwrap(), vec![Vec::new()]);
    }

    #[test]
    fn a_big_group_is_cut_repeating_its_item_key_and_every_line_fits() {
        let groups = vec![
            group(Some("2.key|key|key"), 30_000, 100),
            group(None, 5, 10),
        ];
        let plan = plan(&groups, &Id::Int(1)).unwrap();
        assert!(plan.len() >= 3, "{}", plan.len());
        for size in lines(&groups, &plan) {
            assert!(size <= MAX_LINE_BYTES, "{size}");
        }
        // Items stay in order and none is lost or repeated.
        let mut seen = vec![0; groups.len()];
        for part in plan.iter().flatten() {
            assert_eq!(part.items.start, seen[part.group]);
            seen[part.group] = part.items.end;
        }
        assert_eq!(seen, [30_000, 5]);
    }

    #[test]
    fn many_small_groups_are_packed_exactly() {
        let groups: Vec<DecryptGroup> = (0..60_000).map(|_| group(None, 1, 10)).collect();
        let plan = plan(&groups, &Id::Int(1)).unwrap();
        assert!(plan.len() >= 2);
        let sizes = lines(&groups, &plan);
        for size in &sizes {
            assert!(*size <= MAX_LINE_BYTES);
        }
        // Packed tightly: no request could have taken one more group.
        let one = lines(
            &groups[..1],
            &[vec![Part {
                group: 0,
                items: 0..1,
            }]],
        )[0];
        for size in &sizes[..sizes.len() - 1] {
            assert!(size + one > MAX_LINE_BYTES, "{size}");
        }
        assert_eq!(plan.iter().map(Vec::len).sum::<usize>(), 60_000);
    }

    #[test]
    fn empty_groups_keep_their_place() {
        let groups = vec![group(None, 0, 0), group(None, 2, 5), group(Some("k"), 0, 0)];
        let plan = plan(&groups, &Id::Int(1)).unwrap();
        let parts: Vec<&Part> = plan.iter().flatten().collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0].items, 0..0);
    }

    #[test]
    fn one_cipherstring_that_cannot_fit_is_refused() {
        let groups = vec![DecryptGroup {
            item_key: None,
            items: vec!["a".repeat(MAX_LINE_BYTES)],
        }];
        assert_eq!(plan(&groups, &Id::Int(1)), None);
    }

    #[test]
    fn an_item_key_too_big_to_leave_room_is_refused() {
        let groups = vec![DecryptGroup {
            item_key: Some("k".repeat(MAX_LINE_BYTES - 100)),
            items: vec!["a".repeat(200)],
        }];
        assert_eq!(plan(&groups, &Id::Int(1)), None);
    }
}
