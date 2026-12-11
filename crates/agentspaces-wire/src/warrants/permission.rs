// Copyright 2026 Bad Monkey, Inc.
// Author: Al Baker
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! One right of a warranted group (SPEC §7.5a), a port of Java `Permission`: the text grammar
//! ([`Permission::parse`], [`Permission::text`]) and the CBOR form a role book carries
//! ([`Permission::to_value`], [`Permission::from_value`]).

use std::fmt;

use crate::cbor::{Map, Value};
use crate::schema::{java_whitespace, units};

/// The verb that reads entries.
pub const READ: &str = "read";
/// The verb that writes entries (a renewal and a withdrawal follow it).
pub const WRITE: &str = "write";
/// The verb that takes entries (a completion follows it).
pub const TAKE: &str = "take";
/// The verb of an operation permission.
pub const OP: &str = "op";
/// Whose entries: the acting agent's own.
pub const OWN: &str = "own";
/// Whose entries: anyone's.
pub const ANY: &str = "any";
/// The keyword that introduces the attested tags of a write.
pub const STAMP: &str = "stamp";
/// The space name that stands for every space but `warrants`.
pub const EVERY_SPACE: &str = "*";
/// The longest space name, in UTF-16 units.
pub const MAX_SPACE: usize = 128;
/// The longest kind.
pub const MAX_KIND: usize = 256;
/// The longest attested tag key.
pub const MAX_TAG: usize = 64;
/// The most tags one permission stamps.
pub const MAX_STAMP: usize = 16;
/// The longest operation scope.
pub const MAX_SCOPE: usize = 256;
/// The longest permission text [`Permission::parse`] reads.
pub const MAX_TEXT: usize = 1024;

/// The operations an `op` permission may name: every Java `Authorizer.Operation`, and
/// `SPACE_READ`, which SPEC v0.1.39 adds as the read question of a space (§11).
pub const OPERATIONS: [&str; 13] = [
    "RAFT_VOTER",
    "RAFT_CLIENT",
    "DIRECTIVE_ISSUER",
    "CONNECTOR_SERVE",
    "KEY_HOLDER",
    "SPACE_WRITE",
    "SPACE_TAKE",
    "VOTE",
    "MODEL_SERVE",
    "KEY_ROTATE",
    "CONNECTOR_INVOKE",
    "CONTENT_FETCH",
    "SPACE_READ",
];

/// A permission text the grammar refuses: the 0-based position (in UTF-16 code units, as Java
/// counts a `String`'s characters) of the first token it could not take, and what it expected
/// there (SPEC §7.5a; annex I.10 pins the positions, the wording is informative).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionSyntaxError {
    /// The position of the token the grammar refused.
    pub position: usize,
    /// What the grammar expected there.
    pub expected: String,
}

impl fmt::Display for PermissionSyntaxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "permission refused at position {}: expected {}",
            self.position, self.expected
        )
    }
}

impl std::error::Error for PermissionSyntaxError {}

/// One right: a verb on a space, optionally one kind, own or any entries, and the attested tags a
/// write may set; or an operation with its scope. Built only by [`Permission::parse`],
/// [`Permission::data`], [`Permission::operation`] and [`Permission::from_value`], so every value
/// keeps the rules of Java's constructor.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Permission {
    verb: String,
    space: Option<String>,
    kind: Option<String>,
    whose: Option<String>,
    stamp: Option<Vec<String>>,
    op: Option<String>,
    scope: Option<String>,
}

impl Permission {
    /// A data permission, or why Java's constructor refuses it. `stamp` is put in canonical
    /// order.
    pub fn data(
        verb: &str,
        space: &str,
        kind: Option<&str>,
        whose: &str,
        stamp: Option<Vec<String>>,
    ) -> Result<Permission, String> {
        if !matches!(verb, READ | WRITE | TAKE) {
            return Err(format!("permission.verb is read, write or take: {verb}"));
        }
        if !(valid_space(space) || space == EVERY_SPACE) {
            return Err(format!(
                "permission.space is * or 1 to {MAX_SPACE} characters with no white space, '/' or ',': {space}"
            ));
        }
        if kind.is_some_and(|kind| !valid_kind(kind)) {
            return Err(format!(
                "permission.kind is 1 to {MAX_KIND} characters with no white space or ','"
            ));
        }
        if whose != OWN && whose != ANY {
            return Err(format!("permission.whose is own or any: {whose}"));
        }
        if verb == WRITE && whose != OWN {
            return Err("a write is always own".to_owned());
        }
        let stamp = match stamp {
            Some(tags) => {
                if verb != WRITE {
                    return Err("only a write stamps attested tags".to_owned());
                }
                Some(canonical_tags(tags, "permission.stamp")?)
            }
            None => None,
        };
        Ok(Permission {
            verb: verb.to_owned(),
            space: Some(space.to_owned()),
            kind: kind.map(str::to_owned),
            whose: Some(whose.to_owned()),
            stamp,
            op: None,
            scope: None,
        })
    }

    /// An operation permission, or why Java's constructor refuses it.
    pub fn operation(operation: &str, scope: Option<&str>) -> Result<Permission, String> {
        if !OPERATIONS.contains(&operation) {
            return Err(format!(
                "permission.op is one of the operations: {operation}"
            ));
        }
        if scope.is_some_and(|scope| !valid_scope(scope)) {
            return Err(format!(
                "permission.scope is 1 to {MAX_SCOPE} characters with no white space"
            ));
        }
        Ok(Permission {
            verb: OP.to_owned(),
            space: None,
            kind: None,
            whose: None,
            stamp: None,
            op: Some(operation.to_owned()),
            scope: scope.map(str::to_owned),
        })
    }

    /// `read`, `write`, `take` or `op`.
    pub fn verb(&self) -> &str {
        &self.verb
    }

    /// The space name or `*`; `None` for an operation.
    pub fn space(&self) -> Option<&str> {
        self.space.as_deref()
    }

    /// The kind, or `None` for every kind but the reserved ones.
    pub fn kind(&self) -> Option<&str> {
        self.kind.as_deref()
    }

    /// `own` or `any`; `None` for an operation.
    pub fn whose(&self) -> Option<&str> {
        self.whose.as_deref()
    }

    /// The attested tags a write may set, in canonical order.
    pub fn stamp(&self) -> Option<&[String]> {
        self.stamp.as_deref()
    }

    /// The operation's name.
    pub fn op(&self) -> Option<&str> {
        self.op.as_deref()
    }

    /// The operation's scope, or `None` for every scope.
    pub fn scope(&self) -> Option<&str> {
        self.scope.as_deref()
    }

    /// Whether this is an `op` permission.
    pub fn is_operation(&self) -> bool {
        self.verb == OP
    }

    /// The canonical text: the grammar's form with `own` or `any` always named.
    pub fn text(&self) -> String {
        if self.is_operation() {
            let op = self.op.as_deref().unwrap_or_default();
            return match &self.scope {
                Some(scope) => format!("{OP} {op} {scope}"),
                None => format!("{OP} {op}"),
            };
        }
        let mut out = format!(
            "{} {}",
            self.verb,
            self.space.as_deref().unwrap_or_default()
        );
        if let Some(kind) = &self.kind {
            out.push('/');
            out.push_str(kind);
        }
        out.push(' ');
        out.push_str(self.whose.as_deref().unwrap_or_default());
        if let Some(stamp) = &self.stamp {
            out.push(' ');
            out.push_str(STAMP);
            out.push(' ');
            out.push_str(&stamp.join(","));
        }
        out
    }

    /// The canonical CBOR form, `{v, verb, space?, kind?, whose?, stamp?, op?, scope?}` in that
    /// order with absent fields omitted (`cond` is reserved and never written).
    pub fn to_value(&self) -> Value {
        let mut map = Map::with_capacity(8);
        map.insert("v", 1);
        map.insert("verb", self.verb.as_str());
        if let Some(space) = &self.space {
            map.insert("space", space.as_str());
        }
        if let Some(kind) = &self.kind {
            map.insert("kind", kind.as_str());
        }
        if let Some(whose) = &self.whose {
            map.insert("whose", whose.as_str());
        }
        if let Some(stamp) = &self.stamp {
            map.insert(
                "stamp",
                Value::Array(stamp.iter().map(|tag| Value::from(tag.as_str())).collect()),
            );
        }
        if let Some(op) = &self.op {
            map.insert("op", op.as_str());
        }
        if let Some(scope) = &self.scope {
            map.insert("scope", scope.as_str());
        }
        Value::Map(map)
    }

    /// Reads the CBOR form strictly, as Java's `CborCodec.fromWire` reads the record: exactly the
    /// fields its verb has, in order, none null, `stamp` in canonical order, and no `cond` (a
    /// reader refuses a permission that carries one). `Err` names what broke.
    pub fn from_value(value: &Value) -> Result<Permission, String> {
        let map = value.as_map().ok_or("a permission is a map")?;
        let mut fields = Fields::new(map);
        if fields.int("v")? != 1 {
            return Err("permission.v is 1".to_owned());
        }
        let verb = fields.text("verb")?.to_owned();
        let space = fields.optional_text("space")?;
        let kind = fields.optional_text("kind")?;
        let whose = fields.optional_text("whose")?;
        let stamp = fields.optional_texts("stamp")?;
        let op = fields.optional_text("op")?;
        let scope = fields.optional_text("scope")?;
        if map.contains_key("cond") {
            return Err("permission.cond is reserved and must be absent".to_owned());
        }
        fields.end()?;
        let permission = if verb == OP {
            if space.is_some() || kind.is_some() || whose.is_some() || stamp.is_some() {
                return Err("an op permission names no space, kind, whose or stamp".to_owned());
            }
            Permission::operation(op.ok_or("permission.op is absent")?, scope)?
        } else {
            if op.is_some() || scope.is_some() {
                return Err(format!("a {verb} permission names no op and no scope"));
            }
            let stamp_list = stamp.clone();
            let permission = Permission::data(
                &verb,
                space.ok_or("permission.space is absent")?,
                kind,
                whose.ok_or("permission.whose is absent")?,
                stamp_list,
            )?;
            if permission.stamp.as_deref() != stamp.as_deref() {
                return Err("permission.stamp is not in canonical order".to_owned());
            }
            permission
        };
        Ok(permission)
    }

    /// Reads a permission text (Java `Permission.parse`). Tokens are separated by one or more
    /// spaces or tabs; `read` and `take` default to `any` and `write` to `own`.
    pub fn parse(text: &str) -> Result<Permission, PermissionSyntaxError> {
        let refuse = |position: usize, expected: &str| PermissionSyntaxError {
            position,
            expected: expected.to_owned(),
        };
        let length = units(text);
        if length > MAX_TEXT {
            return Err(refuse(MAX_TEXT, &format!("at most {MAX_TEXT} characters")));
        }
        let tokens = tokens(text);
        if tokens.is_empty() {
            return Err(refuse(length, "read, write, take or op"));
        }
        let mut at = 0;
        let next = |at: usize, expected: &str| -> Result<&Token<'_>, PermissionSyntaxError> {
            tokens.get(at).ok_or_else(|| refuse(length, expected))
        };
        let verb = &tokens[at];
        at += 1;
        if verb.value == OP {
            let name = next(at, "an operation name")?;
            at += 1;
            if !OPERATIONS.contains(&name.value) {
                return Err(refuse(name.position, "an operation name"));
            }
            let mut scope = None;
            if let Some(s) = tokens.get(at) {
                at += 1;
                if !valid_scope(s.value) {
                    return Err(refuse(
                        s.position,
                        &format!("a scope of 1 to {MAX_SCOPE} characters"),
                    ));
                }
                scope = Some(s.value);
            }
            if let Some(extra) = tokens.get(at) {
                return Err(refuse(extra.position, "the end of the permission"));
            }
            return Permission::operation(name.value, scope)
                .map_err(|_| refuse(name.position, "an operation name"));
        }
        if !matches!(verb.value, READ | WRITE | TAKE) {
            return Err(refuse(verb.position, "read, write, take or op"));
        }
        let target = next(at, "a space name or *")?;
        at += 1;
        let (space, kind) = match target.value.find('/') {
            Some(slash) => (
                &target.value[..slash],
                Some((slash, &target.value[slash + 1..])),
            ),
            None => (target.value, None),
        };
        if space != EVERY_SPACE && !valid_space(space) {
            return Err(refuse(target.position, "a space name or *"));
        }
        let kind = match kind {
            Some((slash, kind)) => {
                if !valid_kind(kind) {
                    let offset = units(&target.value[..slash]) + 1;
                    return Err(refuse(
                        target.position + offset,
                        &format!("a kind of 1 to {MAX_KIND} characters"),
                    ));
                }
                Some(kind)
            }
            None => None,
        };
        let mut whose = if verb.value == WRITE { OWN } else { ANY };
        if let Some(w) = tokens.get(at).filter(|t| t.value == OWN || t.value == ANY) {
            at += 1;
            if verb.value == WRITE && w.value == ANY {
                return Err(refuse(w.position, "own (a write is always own)"));
            }
            whose = w.value;
        }
        let mut stamp: Option<Vec<String>> = None;
        if let Some(keyword) = tokens.get(at).filter(|t| t.value == STAMP) {
            at += 1;
            if verb.value != WRITE {
                return Err(refuse(
                    keyword.position,
                    "the end of the permission (only a write stamps)",
                ));
            }
            let tags = next(at, "one or more tag keys separated by ','")?;
            at += 1;
            let mut list: Vec<String> = Vec::new();
            let mut offset = 0;
            for tag in tags.value.split(',') {
                if !valid_tag(tag) || list.iter().any(|seen| seen == tag) || list.len() >= MAX_STAMP
                {
                    return Err(refuse(
                        tags.position + offset,
                        &format!(
                            "a distinct tag key of 1 to {MAX_TAG} characters (at most {MAX_STAMP})"
                        ),
                    ));
                }
                list.push(tag.to_owned());
                offset += units(tag) + 1;
            }
            stamp = Some(list);
        }
        if let Some(extra) = tokens.get(at) {
            let expected = if stamp.is_some() {
                "the end of the permission"
            } else if verb.value == WRITE {
                "own, stamp or the end of the permission"
            } else {
                "own, any or the end of the permission"
            };
            return Err(refuse(extra.position, expected));
        }
        Permission::data(verb.value, space, kind, whose, stamp)
            .map_err(|reason| refuse(target.position, &reason))
    }
}

impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text())
    }
}

/// One token of a permission text and its position in UTF-16 units.
struct Token<'a> {
    value: &'a str,
    position: usize,
}

fn tokens(text: &str) -> Vec<Token<'_>> {
    let mut out = Vec::new();
    let mut start: Option<(usize, usize)> = None; // (byte, unit) of the open token
    let mut unit = 0usize;
    for (byte, c) in text.char_indices() {
        if c == ' ' || c == '\t' {
            if let Some((from, position)) = start.take() {
                out.push(Token {
                    value: &text[from..byte],
                    position,
                });
            }
        } else if start.is_none() {
            start = Some((byte, unit));
        }
        unit += c.len_utf16();
    }
    if let Some((from, position)) = start {
        out.push(Token {
            value: &text[from..],
            position,
        });
    }
    out
}

/// A space name: 1 to [`MAX_SPACE`] characters with no white space, `/`, `,` or `*`.
pub fn valid_space(space: &str) -> bool {
    !space.is_empty()
        && units(space) <= MAX_SPACE
        && !space
            .chars()
            .any(|c| java_whitespace(c) || matches!(c, '/' | ',' | '*'))
}

/// A kind: 1 to [`MAX_KIND`] characters with no white space or `,`. A kind may hold `/`, so it can
/// name a namespaced schema name (D36, 2026-12-10); in the text form the first `/` still separates
/// the space, whose name never holds one.
pub fn valid_kind(kind: &str) -> bool {
    !kind.is_empty()
        && units(kind) <= MAX_KIND
        && !kind.chars().any(|c| java_whitespace(c) || c == ',')
}

/// Whether a permission's kind covers an entry's schema name (SPEC §7.5a, D36): the two are equal,
/// or the kind equals the name's tail after a `.`, `$` or `/` boundary. `Order#v1` covers
/// `com.example.Order#v1`; `ChatMessage` and the full name cover
/// `https://example.org/a2ui/v1/ChatMessage`.
pub fn kind_covers(kind: &str, schema_name: Option<&str>) -> bool {
    schema_name.is_some_and(|name| {
        name.strip_suffix(kind)
            .is_some_and(|head| head.is_empty() || head.ends_with(['.', '$', '/']))
    })
}

/// The kind a refusal names an entry's schema name by (SPEC §7.5a, D36): its tail after the last
/// `.`, `$` or `/` when that tail is a valid kind; otherwise the full name when it is one;
/// otherwise none. The kind returned always covers the name.
pub fn naming_kind(schema_name: Option<&str>) -> Option<&str> {
    let name = schema_name?;
    let tail = name.rsplit(['.', '$', '/']).next().unwrap_or(name);
    if valid_kind(tail) {
        Some(tail)
    } else if valid_kind(name) {
        Some(name)
    } else {
        None
    }
}

/// A tag key: 1 to [`MAX_TAG`] characters with no white space or `,`.
pub fn valid_tag(tag: &str) -> bool {
    !tag.is_empty() && units(tag) <= MAX_TAG && !tag.chars().any(|c| java_whitespace(c) || c == ',')
}

fn valid_scope(scope: &str) -> bool {
    !scope.is_empty() && units(scope) <= MAX_SCOPE && !scope.chars().any(java_whitespace)
}

/// The order of map keys and set elements on the wire (Java `CanonicalMaps.KEY_ORDER`): the
/// shorter UTF-8 first, then bytewise.
pub fn key_order(a: &str, b: &str) -> std::cmp::Ordering {
    (a.len(), a.as_bytes()).cmp(&(b.len(), b.as_bytes()))
}

/// Tag keys in canonical order, refused when empty, over [`MAX_STAMP`], malformed or repeated
/// (Java `Permission.canonicalTags`).
pub(crate) fn canonical_tags(mut tags: Vec<String>, field: &str) -> Result<Vec<String>, String> {
    if tags.is_empty() {
        return Err(format!("{field} is absent rather than empty"));
    }
    if tags.len() > MAX_STAMP {
        return Err(format!("{field} holds at most {MAX_STAMP} tags"));
    }
    tags.sort_by(|a, b| key_order(a, b));
    for (i, tag) in tags.iter().enumerate() {
        if !valid_tag(tag) {
            return Err(format!(
                "{field} holds tag keys of 1 to {MAX_TAG} characters with no white space or ','"
            ));
        }
        if i > 0 && tags[i - 1] == *tag {
            return Err(format!("{field} names a tag twice: {tag}"));
        }
    }
    Ok(tags)
}

/// A strict reader of one record map: fields taken in their declared order, each at most once;
/// [`Fields::end`] refuses anything left over.
pub(crate) struct Fields<'a> {
    entries: std::iter::Peekable<std::slice::Iter<'a, (Value, Value)>>,
}

impl<'a> Fields<'a> {
    pub(crate) fn new(map: &'a Map) -> Self {
        Fields {
            entries: map.as_slice().iter().peekable(),
        }
    }

    /// The next field when it is `name`, else `None` (absent). A null is refused: Java's
    /// constructor refuses it or the re-encoding omits it.
    pub(crate) fn optional(&mut self, name: &str) -> Result<Option<&'a Value>, String> {
        let next: Option<&'a Value> = match self.entries.peek() {
            Some(pair) if pair.0.as_str() == Some(name) => {
                let pair: &'a (Value, Value) = pair;
                Some(&pair.1)
            }
            _ => None,
        };
        match next {
            Some(value) => {
                self.entries.next();
                if value.is_null() {
                    Err(format!("{name} is null"))
                } else {
                    Ok(Some(value))
                }
            }
            None => Ok(None),
        }
    }

    pub(crate) fn required(&mut self, name: &str) -> Result<&'a Value, String> {
        self.optional(name)?
            .ok_or_else(|| format!("{name} is absent or out of order"))
    }

    pub(crate) fn int(&mut self, name: &str) -> Result<i64, String> {
        match self.required(name)? {
            Value::Int(v) => i64::try_from(*v).map_err(|_| format!("{name} is out of range")),
            _ => Err(format!("{name} is not an integer")),
        }
    }

    pub(crate) fn text(&mut self, name: &str) -> Result<&'a str, String> {
        self.required(name)?
            .as_str()
            .ok_or_else(|| format!("{name} is not text"))
    }

    pub(crate) fn optional_text(&mut self, name: &str) -> Result<Option<&'a str>, String> {
        match self.optional(name)? {
            Some(value) => value
                .as_str()
                .map(Some)
                .ok_or_else(|| format!("{name} is not text")),
            None => Ok(None),
        }
    }

    pub(crate) fn texts_of(name: &str, value: &Value) -> Result<Vec<String>, String> {
        value
            .as_array()
            .ok_or_else(|| format!("{name} is not a list"))?
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| format!("{name} holds something other than text"))
            })
            .collect()
    }

    pub(crate) fn texts(&mut self, name: &str) -> Result<Vec<String>, String> {
        let value = self.required(name)?;
        Self::texts_of(name, value)
    }

    pub(crate) fn optional_texts(&mut self, name: &str) -> Result<Option<Vec<String>>, String> {
        match self.optional(name)? {
            Some(value) => Self::texts_of(name, value).map(Some),
            None => Ok(None),
        }
    }

    pub(crate) fn bytes(&mut self, name: &str) -> Result<&'a [u8], String> {
        self.required(name)?
            .as_bytes()
            .ok_or_else(|| format!("{name} is not a byte string"))
    }

    pub(crate) fn end(mut self) -> Result<(), String> {
        match self.entries.next() {
            None => Ok(()),
            Some((key, _)) => Err(format!("an unknown or misplaced field {key:?}")),
        }
    }
}
