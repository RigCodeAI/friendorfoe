//! Bounded ownership state and extraction from upstream responses.
use super::{JsonValue, MAX_OWNED_RESOURCES};
use std::collections::{HashMap, VecDeque};

/// Bounded dynamic BOLA/IDOR ownership cache mapping `(route_prefix, resource_id) -> owner_principal`.
#[derive(Debug, Default)]
pub struct OwnershipTracker {
    owners: HashMap<(String, String), String>,
    insertion_order: VecDeque<(String, String)>,
}

impl OwnershipTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn owner_of(&self, prefix: &str, resource_id: &str) -> Option<&str> {
        self.owners
            .get(&(prefix.to_string(), resource_id.to_string()))
            .map(|s| s.as_str())
    }

    pub fn bind_if_unowned(&mut self, prefix: &str, resource_id: &str, owner: &str) {
        if resource_id.is_empty() || owner.is_empty() {
            return;
        }
        let key = (prefix.to_string(), resource_id.to_string());
        if self.owners.contains_key(&key) {
            return;
        }
        if self.owners.len() >= MAX_OWNED_RESOURCES {
            if let Some(oldest) = self.insertion_order.pop_front() {
                self.owners.remove(&oldest);
            }
        }
        self.owners.insert(key.clone(), owner.to_string());
        self.insertion_order.push_back(key);
    }

    pub fn len(&self) -> usize {
        self.owners.len()
    }

    pub fn is_empty(&self) -> bool {
        self.owners.is_empty()
    }
}

/// Extract resource IDs (`id`, `order_id`, `resource_id`) from a 2xx JSON object or collection response.
pub fn extract_resource_ids(val: &JsonValue) -> Vec<String> {
    let mut out = Vec::new();
    fn pull_id(obj: &JsonValue, out: &mut Vec<String>) {
        for key in ["id", "order_id", "resource_id", "ticket_id"] {
            if let Some(id_str) = obj.get(key).and_then(|v| v.to_param_string()) {
                if !id_str.is_empty() && !id_str.contains('/') {
                    out.push(id_str);
                    return;
                }
            }
        }
    }
    match val {
        JsonValue::Object(_) => {
            pull_id(val, &mut out);
            for coll in ["orders", "items", "data", "records", "results"] {
                if let Some(arr) = val.get(coll).and_then(|v| v.as_array()) {
                    for item in arr {
                        pull_id(item, &mut out);
                    }
                }
            }
        }
        JsonValue::Array(items) => {
            for item in items {
                pull_id(item, &mut out);
            }
        }
        _ => {}
    }
    out
}
