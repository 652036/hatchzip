//! The contents tree. An archive can hold a million entries, so the list view
//! builds rows on demand for what is visible instead of keeping a model per row.
//! The tree changes only the display, not the extraction plan. Rows can be
//! chosen for "Extract selected…", which extracts only those.

use crate::EntryRow;
use hatchzip_core::{archive::Kind, engine::Job, human};
use slint::{Model, ModelNotify, ModelTracker};
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};

pub struct Entry {
    path: Box<str>,
    size: u64,
    kind: Kind,
}

pub fn collect(job: &Job) -> Vec<Entry> {
    job.units
        .iter()
        .rev()
        .flat_map(|u| &u.items)
        .map(|item| Entry {
            path: item.path.to_string_lossy().into(),
            size: item.size,
            kind: item.kind.clone(),
        })
        .collect()
}

#[derive(Default)]
struct Node {
    name: String,
    parent: usize,
    size: u64,
    dir: bool,
    link: bool,
    expanded: bool,
    sorted: bool,
    /// Chosen for "Extract selected…". A folder brings everything inside.
    selected: bool,
    children: Vec<usize>,
}

/// What a drag out of the tree takes: each path with whether it is a
/// folder, the size of it all, and whether it is the selection.
pub type DragRows = (Vec<(String, bool)>, u64, bool);

/// What a selection change touched in the visible rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectionChange {
    None,
    Row(usize),
    Reset,
}

pub struct Entries {
    nodes: Vec<Node>,
    visible: Vec<(usize, i32)>,
    /// The row a Shift-click selects from: the last one clicked.
    anchor: Option<usize>,
    selected_nodes: BTreeSet<usize>,
    chosen_count: usize,
}

impl Entries {
    pub fn new(entries: Vec<Entry>) -> Self {
        let mut nodes = Vec::with_capacity(entries.len().saturating_add(1));
        nodes.push(Node {
            dir: true,
            ..Default::default()
        });
        let mut tree = Self {
            nodes,
            visible: Vec::new(),
            anchor: None,
            selected_nodes: BTreeSet::new(),
            chosen_count: 0,
        };
        let mut folders: HashMap<(usize, &str), usize> = HashMap::new();
        let mut ancestors: Vec<usize> = Vec::new();
        for entry in &entries {
            let mut parts = entry
                .path
                .split(['/', '\\'])
                .filter(|p| !p.is_empty() && *p != ".")
                .peekable();
            let has_parts = parts.peek().is_some();
            let mut parent = 0;
            ancestors.clear();
            ancestors.push(0);
            while let Some(part) = parts.next() {
                let dir = parts.peek().is_some() || entry.kind == Kind::Dir;
                let existing = dir.then(|| folders.get(&(parent, part)).copied()).flatten();
                let child = if let Some(child) = existing {
                    child
                } else {
                    let child = tree.nodes.len();
                    tree.nodes.push(Node {
                        name: part.to_string(),
                        parent,
                        dir,
                        ..Default::default()
                    });
                    tree.nodes[parent].children.push(child);
                    if dir {
                        folders.insert((parent, part), child);
                    }
                    child
                };
                parent = child;
                if dir {
                    ancestors.push(child);
                }
            }
            if has_parts && entry.kind != Kind::Dir {
                tree.nodes[parent].size = entry.size;
                tree.nodes[parent].link = entry.kind != Kind::File;
                for &node in &ancestors {
                    tree.nodes[node].size = tree.nodes[node].size.saturating_add(entry.size);
                }
            }
        }
        drop(folders);
        if let [root] = tree.nodes[0].children.as_slice() {
            let root = *root;
            if tree.nodes[root].dir {
                tree.nodes[root].expanded = true;
            }
        }
        tree.rebuild();
        tree
    }

    fn ensure_sorted(&mut self, node: usize) {
        if self.nodes[node].sorted {
            return;
        }
        self.nodes[node].sorted = true;
        let len = self.nodes[node].children.len();
        if len <= 1 {
            return;
        }
        let mut children = std::mem::take(&mut self.nodes[node].children);
        let mut key_buf = Vec::new();
        let mut keys: Vec<(bool, usize, usize, usize, usize)> = Vec::with_capacity(len);
        let mut utf8 = [0u8; 4];
        for (orig_pos, &child_idx) in children.iter().enumerate() {
            let child = &self.nodes[child_idx];
            let start = key_buf.len();
            if child.name.is_ascii() {
                key_buf.extend(child.name.bytes().map(|b| b.to_ascii_lowercase()));
            } else {
                for ch in child.name.chars().flat_map(char::to_lowercase) {
                    key_buf.extend_from_slice(ch.encode_utf8(&mut utf8).as_bytes());
                }
            }
            let end = key_buf.len();
            keys.push((!child.dir, start, end, orig_pos, child_idx));
        }
        keys.sort_unstable_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| key_buf[a.1..a.2].cmp(&key_buf[b.1..b.2]))
                .then_with(|| self.nodes[a.4].name.cmp(&self.nodes[b.4].name))
                .then_with(|| a.3.cmp(&b.3))
        });
        children.clear();
        children.extend(keys.into_iter().map(|(_, _, _, _, idx)| idx));
        self.nodes[node].children = children;
    }

    fn rebuild(&mut self) {
        self.visible.clear();
        self.ensure_sorted(0);
        let mut stack: Vec<_> = self.nodes[0]
            .children
            .iter()
            .rev()
            .map(|&n| (n, 0))
            .collect();
        while let Some((node, depth)) = stack.pop() {
            self.visible.push((node, depth));
            if self.nodes[node].expanded {
                self.ensure_sorted(node);
                stack.extend(
                    self.nodes[node]
                        .children
                        .iter()
                        .rev()
                        .map(|&n| (n, depth + 1)),
                );
            }
        }
    }

    pub fn toggle(&mut self, row: usize, expand: Option<bool>) -> Option<(bool, usize)> {
        let &(node, depth) = self.visible.get(row)?;
        if !self.nodes[node].dir {
            return None;
        }
        let expanded = expand.unwrap_or(!self.nodes[node].expanded);
        if self.nodes[node].expanded == expanded {
            return None;
        }
        self.nodes[node].expanded = expanded;
        if !expanded {
            let end = self.visible[row + 1..]
                .iter()
                .position(|&(_, d)| d <= depth)
                .map_or(self.visible.len(), |n| row + 1 + n);
            let count = end - row - 1;
            self.visible.drain(row + 1..end);
            Some((false, count))
        } else {
            self.ensure_sorted(node);
            let mut stack: Vec<_> = self.nodes[node]
                .children
                .iter()
                .rev()
                .map(|&n| (n, depth + 1))
                .collect();
            let mut added = Vec::new();
            while let Some((child, child_depth)) = stack.pop() {
                added.push((child, child_depth));
                if self.nodes[child].expanded {
                    self.ensure_sorted(child);
                    stack.extend(
                        self.nodes[child]
                            .children
                            .iter()
                            .rev()
                            .map(|&n| (n, child_depth + 1)),
                    );
                }
            }
            let count = added.len();
            self.visible.splice(row + 1..row + 1, added);
            Some((true, count))
        }
    }

    /// Changes the selection with the row at `row`: `mode` 0 chooses
    /// nothing and only makes it where a Shift-click starts, 1 adds it or
    /// takes it out, 2 selects every row from the last one clicked to it,
    /// and 3 empties the selection.
    pub fn choose(&mut self, row: usize, mode: i32) -> SelectionChange {
        let node = self.visible.get(row).map(|&(n, _)| n);
        if mode == 0 {
            self.anchor = node.or(self.anchor);
            return SelectionChange::None;
        }
        let node = match (mode, node) {
            (3, _) => 0,
            (_, Some(n)) => n,
            (_, None) => return SelectionChange::None,
        };
        match mode {
            1 => {
                let now_selected = !self.nodes[node].selected;
                self.nodes[node].selected = now_selected;
                self.anchor = Some(node);
                if now_selected {
                    self.selected_nodes.insert(node);
                } else {
                    self.selected_nodes.remove(&node);
                }
                if !self.inside_chosen(node) {
                    if !self.nodes[node].dir {
                        if now_selected {
                            self.chosen_count += 1;
                        } else {
                            self.chosen_count -= 1;
                        }
                    } else {
                        self.recompute_chosen_count();
                    }
                }
                SelectionChange::Row(row)
            }
            2 => {
                // The anchor may be inside a folder closed since; the range
                // then starts here.
                let from = self
                    .anchor
                    .and_then(|a| self.visible.iter().position(|&(n, _)| n == a))
                    .unwrap_or(row);
                self.clear_selection();
                for &(n, _) in &self.visible[from.min(row)..=from.max(row)] {
                    self.nodes[n].selected = true;
                    self.selected_nodes.insert(n);
                }
                self.recompute_chosen_count();
                SelectionChange::Reset
            }
            _ => {
                if self.clear_selection() {
                    SelectionChange::Reset
                } else {
                    SelectionChange::None
                }
            }
        }
    }

    fn clear_selection(&mut self) -> bool {
        if self.selected_nodes.is_empty() {
            return false;
        }
        for node in std::mem::take(&mut self.selected_nodes) {
            self.nodes[node].selected = false;
        }
        self.chosen_count = 0;
        true
    }

    fn recompute_chosen_count(&mut self) {
        self.chosen_count = self
            .selected_nodes
            .iter()
            .filter(|&&i| !self.inside_chosen(i))
            .count();
    }

    /// How many paths [`Self::chosen`] gives, without building them.
    pub fn chosen_count(&self) -> usize {
        self.chosen_count
    }

    /// The paths to extract: every chosen row, except those inside a chosen
    /// folder, which comes with everything in it anyway.
    pub fn chosen(&self) -> Vec<String> {
        self.selected_nodes
            .iter()
            .copied()
            .filter(|&i| !self.inside_chosen(i))
            .map(|i| self.path(i))
            .collect()
    }

    /// What dragging the row at `row` takes: the whole selection when the
    /// row is part of it, as file managers do, and the row alone otherwise.
    /// Each path comes with whether it is a folder, then the size of it all
    /// and whether it was the selection.
    pub fn dragged(&self, row: usize) -> Option<DragRows> {
        let &(node, _) = self.visible.get(row)?;
        let chosen = self.nodes[node].selected || self.inside_chosen(node);
        let picked: Vec<usize> = if chosen {
            self.selected_nodes
                .iter()
                .copied()
                .filter(|&i| !self.inside_chosen(i))
                .collect()
        } else {
            vec![node]
        };
        let size = picked
            .iter()
            .fold(0u64, |sum, &i| sum.saturating_add(self.nodes[i].size));
        let paths = picked
            .iter()
            .map(|&i| (self.path(i), self.nodes[i].dir))
            .collect();
        Some((paths, size, chosen))
    }

    fn inside_chosen(&self, mut node: usize) -> bool {
        while node != 0 {
            node = self.nodes[node].parent;
            if self.nodes[node].selected {
                return true;
            }
        }
        false
    }

    // Only rows requested by ListView allocate a full path for accessibility.
    fn path(&self, mut node: usize) -> String {
        let mut parts = Vec::new();
        while node != 0 {
            parts.push(self.nodes[node].name.as_str());
            node = self.nodes[node].parent;
        }
        parts.reverse();
        parts.join("/")
    }

    #[cfg(test)]
    pub fn rows(&self) -> Vec<EntryRow> {
        self.visible
            .iter()
            .map(|&(i, depth)| {
                let n = &self.nodes[i];
                EntryRow {
                    name: n.name.as_str().into(),
                    path: self.path(i).into(),
                    size: if n.link {
                        "link".into()
                    } else {
                        human(n.size).into()
                    },
                    dir: n.dir,
                    link: n.link,
                    expanded: n.expanded,
                    depth,
                    selected: n.selected,
                }
            })
            .collect()
    }
}

pub struct EntriesModel {
    tree: RefCell<Entries>,
    notify: ModelNotify,
}

impl EntriesModel {
    pub fn new(tree: Entries) -> Self {
        Self {
            tree: RefCell::new(tree),
            notify: ModelNotify::default(),
        }
    }

    pub fn navigate(&self, row: usize, right: bool) -> usize {
        let tree = self.tree.borrow();
        let Some(&(node, depth)) = tree.visible.get(row) else {
            return row;
        };
        let current = &tree.nodes[node];
        match (right, current.expanded) {
            (true, true) if !current.children.is_empty() => row + 1,
            (false, false) if depth > 0 => {
                // Walk the visible indices without building any display rows.
                tree.visible[..row]
                    .iter()
                    .rposition(|&(id, _)| id == current.parent)
                    .unwrap_or(row)
            }
            _ if current.dir && right != current.expanded => {
                drop(tree);
                self.toggle(row, Some(right));
                row
            }
            _ => row,
        }
    }

    /// See [`Entries::choose`]. Returns how many rows are chosen now.
    pub fn choose(&self, row: usize, mode: i32) -> usize {
        let (change, count) = {
            let mut tree = self.tree.borrow_mut();
            let change = tree.choose(row, mode);
            (change, tree.chosen_count())
        };
        match change {
            SelectionChange::None => {}
            SelectionChange::Row(r) => self.notify.row_changed(r),
            SelectionChange::Reset => self.notify.reset(),
        }
        count
    }

    pub fn chosen(&self) -> Vec<String> {
        self.tree.borrow().chosen()
    }

    /// See [`Entries::dragged`].
    pub fn dragged(&self, row: usize) -> Option<DragRows> {
        self.tree.borrow().dragged(row)
    }

    pub fn toggle(&self, row: usize, expand: Option<bool>) {
        let change = self.tree.borrow_mut().toggle(row, expand);
        if let Some((added, count)) = change {
            if count > 0 {
                if added {
                    self.notify.row_added(row + 1, count);
                } else {
                    self.notify.row_removed(row + 1, count);
                }
            }
            self.notify.row_changed(row);
        }
    }
}

impl Model for EntriesModel {
    type Data = EntryRow;

    fn row_count(&self) -> usize {
        self.tree.borrow().visible.len()
    }

    fn row_data(&self, row: usize) -> Option<EntryRow> {
        let tree = self.tree.borrow();
        let &(i, depth) = tree.visible.get(row)?;
        let n = &tree.nodes[i];
        Some(EntryRow {
            name: n.name.as_str().into(),
            path: tree.path(i).into(),
            size: if n.link {
                "link".into()
            } else {
                human(n.size).into()
            },
            dir: n.dir,
            link: n.link,
            expanded: n.expanded,
            depth,
            selected: n.selected,
        })
    }

    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.notify
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str, size: u64) -> Entry {
        Entry {
            path: path.into(),
            size,
            kind: Kind::File,
        }
    }

    #[test]
    fn right_on_an_expanded_empty_folder_keeps_selection() {
        let model = EntriesModel::new(Entries::new(vec![
            Entry {
                path: "empty".into(),
                size: 0,
                kind: Kind::Dir,
            },
            file("sibling", 1),
        ]));
        assert_eq!(model.navigate(0, true), 0);
        assert!(model.row_data(0).unwrap().expanded);
        assert_eq!(model.navigate(0, true), 0);
        assert_eq!(model.row_data(1).unwrap().path, "sibling");
    }

    #[test]
    fn implicit_folders_sort_expand_and_sum() {
        let mut tree = Entries::new(vec![file("root/z.txt", 7), file("root/sub/a.txt", 3)]);
        let rows = tree.rows();
        assert_eq!(
            rows.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            ["root", "sub", "z.txt"]
        );
        assert_eq!(rows[0].size.as_str(), human(10));
        tree.toggle(1, Some(true));
        assert_eq!(
            tree.rows()
                .iter()
                .map(|r| r.name.as_str().to_string())
                .collect::<Vec<_>>(),
            ["root", "sub", "a.txt", "z.txt"]
        );
        tree.toggle(0, Some(false));
        assert_eq!(tree.rows().len(), 1);
    }

    #[test]
    fn multiple_roots_and_nested_expansion() {
        let mut tree = Entries::new(vec![
            file("folder/nested/file", 4),
            file("a.txt", 2),
            Entry {
                path: "folder".into(),
                size: 0,
                kind: Kind::Dir,
            },
        ]);
        assert_eq!(
            tree.rows()
                .iter()
                .map(|r| r.name.as_str().to_string())
                .collect::<Vec<_>>(),
            ["folder", "a.txt"]
        );
        tree.toggle(0, Some(true));
        tree.toggle(1, Some(true));
        tree.toggle(0, Some(false));
        tree.toggle(0, Some(true));
        assert_eq!(
            tree.rows()
                .iter()
                .map(|r| r.name.as_str().to_string())
                .collect::<Vec<_>>(),
            ["folder", "nested", "file", "a.txt"]
        );
    }

    #[test]
    fn repeated_names_keep_their_full_paths() {
        let model = EntriesModel::new(Entries::new(vec![
            file("root/a/bin/tool", 1),
            file("root/b/bin/tool", 2),
        ]));
        for path in ["root/a", "root/a/bin", "root/b", "root/b/bin"] {
            let row = (0..model.row_count())
                .find(|&row| model.row_data(row).unwrap().path == path)
                .unwrap();
            model.toggle(row, Some(true));
        }
        let paths: Vec<_> = (0..model.row_count())
            .map(|row| model.row_data(row).unwrap().path.to_string())
            .collect();
        assert_eq!(
            paths,
            [
                "root",
                "root/a",
                "root/a/bin",
                "root/a/bin/tool",
                "root/b",
                "root/b/bin",
                "root/b/bin/tool"
            ]
        );
    }

    #[test]
    fn names_sort_without_case_affecting_order() {
        let tree = Entries::new(vec![
            file("z.txt", 1),
            file("Beta.txt", 1),
            file("alpha.txt", 1),
        ]);
        assert_eq!(
            tree.rows()
                .iter()
                .map(|r| r.name.as_str().to_string())
                .collect::<Vec<_>>(),
            ["alpha.txt", "Beta.txt", "z.txt"]
        );
    }

    #[test]
    fn folder_total_includes_link_sizes() {
        let tree = Entries::new(vec![
            file("root/file", 5),
            Entry {
                path: "root/link".into(),
                size: 5,
                kind: Kind::HardLink("root/file".into()),
            },
        ]);
        assert_eq!(tree.rows()[0].size.as_str(), human(10));
        assert_eq!(tree.rows()[2].size.as_str(), "link");
        let model = EntriesModel::new(tree);
        assert!(!model.row_data(0).unwrap().link);
        assert!(!model.row_data(1).unwrap().link);
        assert!(model.row_data(2).unwrap().link);
    }

    #[test]
    fn rows_are_added_by_range_and_cleared() {
        let model = EntriesModel::new(Entries::new(vec![
            file("a.txt", 1),
            file("b.txt", 1),
            file("c.txt", 1),
            file("d/e.txt", 1),
        ]));
        let names = || {
            (0..model.row_count())
                .filter(|&r| model.row_data(r).unwrap().selected)
                .map(|r| model.row_data(r).unwrap().path.to_string())
                .collect::<Vec<_>>()
        };
        // The folder sorts first: d, a.txt, b.txt, c.txt.
        assert_eq!(model.choose(1, 0), 0, "a plain click chooses nothing");
        assert_eq!(model.choose(1, 1), 1);
        assert_eq!(model.choose(3, 1), 2);
        assert_eq!(names(), ["a.txt", "c.txt"]);
        assert_eq!(model.choose(3, 1), 1, "a second Ctrl-click takes it out");
        assert_eq!(model.choose(1, 0), 1, "nor does it clear the selection");
        assert_eq!(model.choose(3, 2), 3, "Shift selects from the click");
        assert_eq!(names(), ["a.txt", "b.txt", "c.txt"]);
        assert_eq!(model.choose(0, 3), 0, "Escape empties it");
        assert!(names().is_empty());
        assert_eq!(model.choose(0, 1), 1);
        assert_eq!(names(), ["d"]);
        // Inside a chosen folder, a chosen file adds nothing to extract.
        model.toggle(0, Some(true));
        assert_eq!(model.choose(1, 1), 1);
        assert_eq!(names(), ["d", "d/e.txt"]);
        assert_eq!(model.chosen(), ["d"]);
        // A closed folder keeps what was chosen inside it.
        model.choose(0, 1);
        model.toggle(0, Some(false));
        assert_eq!(model.chosen(), ["d/e.txt"]);
        assert!(names().is_empty());
        // Escape works with no row under the cursor too.
        assert_eq!(model.choose(99, 3), 0);
        assert!(model.chosen().is_empty());
    }

    #[test]
    fn dragging_takes_the_selection_or_the_row_alone() {
        let model = EntriesModel::new(Entries::new(vec![
            file("a.txt", 1),
            file("b.txt", 2),
            file("d/e.txt", 4),
        ]));
        // d, a.txt, b.txt; nothing chosen drags the row under the pointer.
        assert_eq!(
            model.dragged(1),
            Some((vec![("a.txt".to_string(), false)], 1, false))
        );
        assert_eq!(
            model.dragged(0),
            Some((vec![("d".to_string(), true)], 4, false))
        );
        model.choose(0, 1);
        model.choose(2, 1);
        let (mut paths, size, chosen) = model.dragged(2).unwrap();
        paths.sort();
        assert_eq!(
            paths,
            [("b.txt".to_string(), false), ("d".to_string(), true)]
        );
        assert_eq!((size, chosen), (6, true));
        // A row outside the selection goes alone, and leaves it as it is.
        assert_eq!(
            model.dragged(1),
            Some((vec![("a.txt".to_string(), false)], 1, false))
        );
        assert_eq!(model.chosen().len(), 2);
        // A row inside a chosen folder takes the selection with it.
        model.toggle(0, Some(true));
        assert_eq!(model.row_data(1).unwrap().path, "d/e.txt");
        assert!(model.dragged(1).unwrap().2);
        assert_eq!(model.dragged(99), None);
    }

    #[test]
    fn large_archive_starts_with_only_visible_rows() {
        let entries = (0..100_000)
            .map(|i| file(&format!("root/{i:06}/file"), 1))
            .collect();
        let tree = Entries::new(entries);
        assert_eq!(tree.visible.len(), 100_001);
        assert_eq!(tree.nodes[1].size, 100_000);
        assert!(tree.rows().iter().all(|r| r.name != "file"));
    }

    #[test]
    fn nested_folder_and_child_toggles_keep_chosen_count_exact() {
        let mut tree = Entries::new(vec![
            file("a/b/c.txt", 1),
            file("a/b/d.txt", 2),
            file("a/e.txt", 3),
            file("f.txt", 4),
        ]);
        // Expand a (row 0) and a/b (row 1): visible is a, a/b, a/b/c.txt, a/b/d.txt, a/e.txt, f.txt.
        tree.toggle(0, Some(true));
        tree.toggle(1, Some(true));

        // Select two leaves inside a/b.
        assert_eq!(tree.choose(2, 1), SelectionChange::Row(2));
        assert_eq!(tree.chosen_count(), 1);
        assert_eq!(tree.choose(3, 1), SelectionChange::Row(3));
        assert_eq!(tree.chosen_count(), 2);

        // Selecting a/b shadows both leaves -> count drops to 1.
        assert_eq!(tree.choose(1, 1), SelectionChange::Row(1));
        assert_eq!(tree.chosen_count(), 1);
        assert_eq!(tree.chosen(), ["a/b"]);

        // Toggling a shadowed leaf does not change count.
        assert_eq!(tree.choose(2, 1), SelectionChange::Row(2));
        assert_eq!(tree.chosen_count(), 1);
        assert_eq!(tree.chosen(), ["a/b"]);

        // Selecting root folder a shadows a/b and its remaining leaf.
        assert_eq!(tree.choose(0, 1), SelectionChange::Row(0));
        assert_eq!(tree.chosen_count(), 1);
        assert_eq!(tree.chosen(), ["a"]);

        // Deselecting a unshadows a/b (which still shadows d.txt).
        assert_eq!(tree.choose(0, 1), SelectionChange::Row(0));
        assert_eq!(tree.chosen_count(), 1);
        assert_eq!(tree.chosen(), ["a/b"]);

        // Deselecting a/b unshadows d.txt.
        assert_eq!(tree.choose(1, 1), SelectionChange::Row(1));
        assert_eq!(tree.chosen_count(), 1);
        assert_eq!(tree.chosen(), ["a/b/d.txt"]);

        // Deselecting d.txt leaves nothing chosen.
        assert_eq!(tree.choose(3, 1), SelectionChange::Row(3));
        assert_eq!(tree.chosen_count(), 0);
        assert!(tree.chosen().is_empty());
    }

    #[test]
    fn selection_changes_match_notification_batches() {
        let mut tree = Entries::new(vec![
            file("a.txt", 1),
            file("b.txt", 2),
            file("c.txt", 3),
            file("d/e.txt", 4),
        ]);
        // Plain click and empty clear emit no notification.
        assert_eq!(tree.choose(1, 0), SelectionChange::None);
        assert_eq!(tree.choose(0, 3), SelectionChange::None);
        assert_eq!(tree.choose(99, 1), SelectionChange::None);
        assert_eq!(tree.choose(99, 2), SelectionChange::None);

        // Single toggle emits Row(row).
        assert_eq!(tree.choose(1, 1), SelectionChange::Row(1));
        assert_eq!(tree.chosen_count(), 1);

        // Range selection emits Reset.
        assert_eq!(tree.choose(3, 2), SelectionChange::Reset);
        assert_eq!(tree.chosen_count(), 3);
        assert_eq!(tree.chosen(), ["a.txt", "b.txt", "c.txt"]);

        // Non-empty clear emits Reset; second clear emits None.
        assert_eq!(tree.choose(0, 3), SelectionChange::Reset);
        assert_eq!(tree.chosen_count(), 0);
        assert_eq!(tree.choose(0, 3), SelectionChange::None);

        // Collapsed selection still triggers Reset on clear.
        tree.toggle(0, Some(true));
        assert_eq!(tree.choose(1, 1), SelectionChange::Row(1));
        tree.toggle(0, Some(false));
        assert_eq!(tree.chosen_count(), 1);
        assert_eq!(tree.chosen(), ["d/e.txt"]);
        assert_eq!(tree.choose(0, 3), SelectionChange::Reset);
        assert_eq!(tree.chosen_count(), 0);
        assert!(tree.chosen().is_empty());
    }

    #[test]
    fn range_selection_across_expanded_folder_shadows_children() {
        let model = EntriesModel::new(Entries::new(vec![
            file("dir/one.txt", 1),
            file("dir/two.txt", 2),
            file("z.txt", 3),
        ]));
        // Expand dir: visible rows are dir (0), dir/one.txt (1), dir/two.txt (2), z.txt (3).
        model.toggle(0, Some(true));
        assert_eq!(model.choose(0, 0), 0);
        // Shift-click from dir to z.txt selects all 4 rows, but only dir and z.txt are top-level.
        assert_eq!(model.choose(3, 2), 2);
        assert_eq!(model.chosen(), ["dir", "z.txt"]);
        // Anchor inside a collapsed folder falls back to the clicked row.
        assert_eq!(model.choose(1, 0), 2);
        model.toggle(0, Some(false));
        assert_eq!(model.choose(1, 2), 1);
        assert_eq!(model.chosen(), ["z.txt"]);
    }

    #[test]
    fn lazy_sorting_defers_collapsed_folders_and_orders_mixed_and_non_ascii_names() {
        let mut tree = Entries::new(vec![
            file("a/zeta.txt", 1),
            file("a/Alpha.txt", 1),
            file("a/alpha.txt", 1),
            file("a/\u{00c4}pfel.txt", 1),
            file("a/\u{00e4}pfel.txt", 1),
            file("a/sub/b.txt", 1),
            file("b/2.txt", 1),
            file("b/1.txt", 1),
        ]);
        // Root is sorted, while collapsed top-level folders stay unsorted until expanded.
        assert!(tree.nodes[0].sorted);
        let a_idx = tree.nodes[0].children[0];
        let b_idx = tree.nodes[0].children[1];
        assert_eq!(tree.nodes[a_idx].name, "a");
        assert_eq!(tree.nodes[b_idx].name, "b");
        assert!(!tree.nodes[a_idx].sorted);
        assert!(!tree.nodes[b_idx].sorted);

        // Expanding `a` sorts it once with directories first, case-insensitive, exact tie-breaker.
        assert_eq!(tree.toggle(0, Some(true)), Some((true, 6)));
        assert!(tree.nodes[a_idx].sorted);
        assert!(!tree.nodes[b_idx].sorted);
        let visible_a: Vec<String> = tree.visible[1..7]
            .iter()
            .map(|&(n, _)| tree.nodes[n].name.clone())
            .collect();
        assert_eq!(
            visible_a,
            [
                "sub",
                "Alpha.txt",
                "alpha.txt",
                "zeta.txt",
                "\u{00c4}pfel.txt",
                "\u{00e4}pfel.txt",
            ]
        );

        // Repeated collapse and expand keep the exact same order.
        assert_eq!(tree.toggle(0, Some(false)), Some((false, 6)));
        assert_eq!(tree.toggle(0, Some(true)), Some((true, 6)));
        let visible_a_again: Vec<String> = tree.visible[1..7]
            .iter()
            .map(|&(n, _)| tree.nodes[n].name.clone())
            .collect();
        assert_eq!(visible_a_again, visible_a);
    }

    #[test]
    fn slash_backslash_and_dot_segments_are_normalized() {
        let tree = Entries::new(vec![
            file("/./root\\./b.txt", 2),
            file(".\\root//a.txt", 3),
            file("./.", 10),
        ]);
        // Single top-level folder `root` auto-expands and sorts its children.
        let names: Vec<&str> = tree
            .visible
            .iter()
            .map(|&(n, _)| tree.nodes[n].name.as_str())
            .collect();
        assert_eq!(names, ["root", "a.txt", "b.txt"]);
        assert_eq!(tree.nodes[0].size, 5);
    }

    #[test]
    #[ignore]
    fn bench_entries_new_100k_nested() {
        use std::time::Instant;

        let make = || {
            (0..100_000)
                .map(|i| {
                    file(
                        &format!(
                            "root/dir_{:03}/sub_{:02}/file_{i:06}.bin",
                            i / 1000,
                            (i / 10) % 100
                        ),
                        1,
                    )
                })
                .collect::<Vec<_>>()
        };
        let iters = 5;
        let mut total = std::time::Duration::ZERO;
        for _ in 0..iters {
            let entries = make();
            let start = Instant::now();
            let tree = Entries::new(entries);
            total += start.elapsed();
            assert!(!tree.visible.is_empty());
        }
        println!("bench_entries_new_100k_nested: {:?}/op", total / iters);
    }

    #[test]
    #[ignore]
    fn bench_choose_100k_entries() {
        use std::time::Instant;

        let entries = (0..100_000)
            .map(|i| file(&format!("root/{i:06}/file"), 1))
            .collect();
        let model = EntriesModel::new(Entries::new(entries));
        let iters = 200;

        let start = Instant::now();
        for i in 0..iters {
            assert_eq!(model.choose(1 + (i % 100_000), 0), 0);
        }
        let mode0 = start.elapsed();

        let start = Instant::now();
        for i in 0..iters {
            let _ = model.choose(1 + (i % 100_000), 1);
        }
        let mode1 = start.elapsed();

        let _ = model.choose(1, 0);
        let start = Instant::now();
        for _ in 0..20 {
            assert_eq!(model.choose(500, 2), 500);
        }
        let mode2 = start.elapsed();

        let start = Instant::now();
        for _ in 0..20 {
            let _ = model.choose(1, 0);
            let _ = model.choose(500, 2);
            let t = Instant::now();
            assert_eq!(model.choose(0, 3), 0);
            let _ = t.elapsed();
        }
        let mode3_clear_empty_start = Instant::now();
        for _ in 0..iters {
            assert_eq!(model.choose(0, 3), 0);
        }
        let mode3_empty = mode3_clear_empty_start.elapsed();
        let _ = start.elapsed();

        let mut mode3_nonempty = std::time::Duration::ZERO;
        for _ in 0..20 {
            let _ = model.choose(1, 0);
            let _ = model.choose(500, 2);
            let t = Instant::now();
            assert_eq!(model.choose(0, 3), 0);
            mode3_nonempty += t.elapsed();
        }

        println!(
            "bench_choose_100k_entries: mode0={:?}/op, mode1={:?}/op, mode2(500)={:?}/op, mode3_nonempty(500)={:?}/op, mode3_empty={:?}/op",
            mode0 / iters as u32,
            mode1 / iters as u32,
            mode2 / 20,
            mode3_nonempty / 20,
            mode3_empty / iters as u32,
        );
    }

    #[test]
    fn ensure_sorted_matches_char_to_lowercase_and_exact_tie_break() {
        let mut entries = vec![
            file("root/file_b.txt", 1),
            file("root/File_a.txt", 1),
            file("root/file_a.txt", 1),
            file("root/İ.txt", 1),
            file("root/i.txt", 1),
            file("root/ß.txt", 1),
            file("root/Σ.txt", 1),
            file("root/σ.txt", 1),
            file("root/ς.txt", 1),
            file("root/Äpfel.txt", 1),
            file("root/äpfel.txt", 1),
            Entry {
                path: "root/Zdir".into(),
                size: 0,
                kind: Kind::Dir,
            },
            Entry {
                path: "root/adir".into(),
                size: 0,
                kind: Kind::Dir,
            },
            Entry {
                path: "root/Adir".into(),
                size: 0,
                kind: Kind::Dir,
            },
        ];

        // Build reference order using the original iterator-based comparator.
        let mut expected: Vec<(bool, String)> = entries
            .iter()
            .map(|e| {
                (
                    e.kind == Kind::Dir,
                    e.path.strip_prefix("root/").unwrap().to_string(),
                )
            })
            .collect();
        expected.sort_by(|(da, na), (db, nb)| {
            db.cmp(da)
                .then_with(|| {
                    na.chars()
                        .flat_map(char::to_lowercase)
                        .cmp(nb.chars().flat_map(char::to_lowercase))
                })
                .then_with(|| na.cmp(nb))
        });

        let tree = Entries::new(std::mem::take(&mut entries));
        let got: Vec<(bool, String)> = tree
            .rows()
            .into_iter()
            .skip(1)
            .map(|r| (r.dir, r.name.to_string()))
            .collect();
        assert_eq!(got, expected);
    }

    #[test]
    #[ignore]
    fn bench_entries_sort_100k_siblings() {
        use std::time::Instant;

        let make = || -> Vec<Entry> {
            (0..100_000usize)
                .map(|i| {
                    let prefix = if i % 2 == 0 { "Asset" } else { "asset" };
                    let suffix = (i.wrapping_mul(2654435761)) % 100_000;
                    file(&format!("root/{prefix}_{suffix:05}_{i:05}.bin"), 1)
                })
                .collect()
        };
        let iters = 5;
        let mut total = std::time::Duration::ZERO;
        for _ in 0..iters {
            let entries = make();
            let start = Instant::now();
            let tree = Entries::new(entries);
            total += start.elapsed();
            assert_eq!(tree.visible.len(), 100_001);
        }
        println!(
            "bench_entries_sort_100k_siblings: {:?}/op",
            total / iters as u32
        );
    }
}
