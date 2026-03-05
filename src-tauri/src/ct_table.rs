use roxmltree::{Document, Node};
use std::{collections::BTreeMap, fmt::Write as _};

use crate::models::{CtImportSummary, ValueType, WatchEntry};

enum AddressSeed {
    Absolute {
        address: u64,
        expression: String,
        pointer_offsets: Vec<i64>,
    },
    Expression {
        expression: String,
        pointer_offsets: Vec<i64>,
    },
}

#[derive(Default)]
struct GroupTree<'a> {
    groups: BTreeMap<String, GroupTree<'a>>,
    entries: Vec<&'a WatchEntry>,
}

pub fn parse_cheat_table_xml(content: &str) -> Result<CtImportSummary, String> {
    let doc = Document::parse(content).map_err(|err| format!("invalid CT xml: {err}"))?;

    let cheat_entries = find_root_cheat_entries(doc.root_element())
        .ok_or_else(|| "invalid CT file: <CheatEntries> node was not found".to_string())?;

    let mut entries = Vec::<WatchEntry>::new();
    let mut warnings = Vec::<String>::new();
    let mut skipped = 0_usize;
    let mut sequence = 0_usize;

    parse_cheat_entries_node(
        cheat_entries,
        &mut sequence,
        &mut entries,
        &mut warnings,
        &mut skipped,
        &[],
    );

    Ok(CtImportSummary {
        imported: entries.len(),
        skipped,
        warnings,
        entries,
    })
}

pub fn build_cheat_table_xml(entries: &[WatchEntry]) -> Result<String, String> {
    let mut xml = String::new();
    xml.push_str("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    xml.push_str("<CheatTable>\n");
    xml.push_str("  <CheatEntries>\n");

    let mut sorted_entries: Vec<&WatchEntry> = entries.iter().collect();
    sorted_entries.sort_by(|left, right| {
        let left_path = normalize_group_path(left);
        let right_path = normalize_group_path(right);
        left_path
            .cmp(&right_path)
            .then(left.alias.cmp(&right.alias))
            .then(left.address.cmp(&right.address))
    });

    let mut root = GroupTree::default();
    for entry in sorted_entries {
        insert_group_entry(&mut root, entry);
    }

    let mut next_id = 1_usize;
    write_group_children(&mut xml, &root, 2, &mut next_id)?;

    xml.push_str("  </CheatEntries>\n");
    xml.push_str("</CheatTable>\n");

    Ok(xml)
}

fn normalize_group_path(entry: &WatchEntry) -> Vec<String> {
    entry
        .group_path
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(|segment| segment.trim())
        .filter(|segment| !segment.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn insert_group_entry<'a>(root: &mut GroupTree<'a>, entry: &'a WatchEntry) {
    let mut cursor = root;
    for segment in normalize_group_path(entry) {
        cursor = cursor.groups.entry(segment).or_default();
    }
    cursor.entries.push(entry);
}

fn write_group_children(
    xml: &mut String,
    node: &GroupTree<'_>,
    indent: usize,
    next_id: &mut usize,
) -> Result<(), String> {
    for (group_name, child) in &node.groups {
        let prefix = " ".repeat(indent);
        writeln!(xml, "{prefix}<CheatEntry>").map_err(|err| err.to_string())?;
        writeln!(xml, "{prefix}  <ID>{}</ID>", *next_id).map_err(|err| err.to_string())?;
        *next_id = next_id.saturating_add(1);
        writeln!(
            xml,
            "{prefix}  <Description>{}</Description>",
            escape_xml_text(&format!("\"{group_name}\""))
        )
        .map_err(|err| err.to_string())?;
        writeln!(xml, "{prefix}  <GroupHeader>1</GroupHeader>").map_err(|err| err.to_string())?;
        writeln!(xml, "{prefix}  <CheatEntries>").map_err(|err| err.to_string())?;
        write_group_children(xml, child, indent + 4, next_id)?;
        writeln!(xml, "{prefix}  </CheatEntries>").map_err(|err| err.to_string())?;
        writeln!(xml, "{prefix}</CheatEntry>").map_err(|err| err.to_string())?;
    }

    for entry in &node.entries {
        write_watch_entry_xml(xml, entry, indent, next_id)?;
    }

    Ok(())
}

fn write_watch_entry_xml(
    xml: &mut String,
    entry: &WatchEntry,
    indent: usize,
    next_id: &mut usize,
) -> Result<(), String> {
    let description = entry.alias.as_deref().unwrap_or("No Description");
    let escaped_description = escape_xml_text(&format!("\"{description}\""));
    let variable_type = ce_variable_type(&entry.value_type);
    let address_text = entry
        .address_expression
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("{:X}", entry.address));

    let prefix = " ".repeat(indent);
    writeln!(xml, "{prefix}<CheatEntry>").map_err(|err| err.to_string())?;
    writeln!(xml, "{prefix}  <ID>{}</ID>", *next_id).map_err(|err| err.to_string())?;
    *next_id = next_id.saturating_add(1);
    writeln!(
        xml,
        "{prefix}  <Description>{}</Description>",
        escaped_description
    )
    .map_err(|err| err.to_string())?;
    writeln!(xml, "{prefix}  <VariableType>{}</VariableType>", variable_type)
        .map_err(|err| err.to_string())?;
    writeln!(
        xml,
        "{prefix}  <Address>{}</Address>",
        escape_xml_text(&address_text)
    )
    .map_err(|err| err.to_string())?;

    if let Some(offsets) = entry.pointer_offsets.as_ref() {
        if !offsets.is_empty() {
            writeln!(xml, "{prefix}  <Offsets>").map_err(|err| err.to_string())?;
            for offset in offsets {
                writeln!(
                    xml,
                    "{prefix}    <Offset>{}</Offset>",
                    format_ce_signed_number(*offset)
                )
                .map_err(|err| err.to_string())?;
            }
            writeln!(xml, "{prefix}  </Offsets>").map_err(|err| err.to_string())?;
        }
    }

    if entry.frozen {
        writeln!(xml, "{prefix}  <Active>1</Active>").map_err(|err| err.to_string())?;
        writeln!(
            xml,
            "{prefix}  <LastState Value=\"{}\" Activated=\"1\"/>",
            escape_xml_attr(&entry.value)
        )
        .map_err(|err| err.to_string())?;
    } else {
        writeln!(
            xml,
            "{prefix}  <LastState Value=\"{}\"/>",
            escape_xml_attr(&entry.value)
        )
        .map_err(|err| err.to_string())?;
    }
    writeln!(xml, "{prefix}</CheatEntry>").map_err(|err| err.to_string())?;

    Ok(())
}

fn find_root_cheat_entries<'a, 'input>(root: Node<'a, 'input>) -> Option<Node<'a, 'input>> {
    if root.is_element() && root.has_tag_name("CheatEntries") {
        return Some(root);
    }

    if root.is_element() && root.has_tag_name("CheatTable") {
        if let Some(node) = first_child_element(root, "CheatEntries") {
            return Some(node);
        }
    }

    root.descendants()
        .find(|node| node.is_element() && node.has_tag_name("CheatEntries"))
}

fn parse_cheat_entries_node(
    entries_node: Node<'_, '_>,
    sequence: &mut usize,
    output: &mut Vec<WatchEntry>,
    warnings: &mut Vec<String>,
    skipped: &mut usize,
    group_path: &[String],
) {
    for entry_node in entries_node
        .children()
        .filter(|node| node.is_element() && node.has_tag_name("CheatEntry"))
    {
        let description = child_text(entry_node, "Description")
            .map(|text| strip_description_quotes(text.trim()).to_string())
            .unwrap_or_default();
        let group_header = parse_bool_flag(child_text(entry_node, "GroupHeader"));

        parse_cheat_entry(
            entry_node,
            sequence,
            output,
            warnings,
            skipped,
            group_path,
        );

        if let Some(children_node) = first_child_element(entry_node, "CheatEntries") {
            let mut next_path = group_path.to_vec();
            if group_header {
                let normalized = description.trim();
                if !normalized.is_empty() {
                    next_path.push(normalized.to_string());
                }
            }
            parse_cheat_entries_node(
                children_node,
                sequence,
                output,
                warnings,
                skipped,
                &next_path,
            );
        }
    }
}

fn parse_cheat_entry(
    entry_node: Node<'_, '_>,
    sequence: &mut usize,
    output: &mut Vec<WatchEntry>,
    warnings: &mut Vec<String>,
    skipped: &mut usize,
    group_path: &[String],
) {
    *sequence = sequence.saturating_add(1);

    let description = child_text(entry_node, "Description")
        .map(|text| strip_description_quotes(text.trim()).to_string())
        .unwrap_or_default();
    let label = if description.is_empty() {
        format!("entry #{}", *sequence)
    } else {
        description.clone()
    };

    let group_header = parse_bool_flag(child_text(entry_node, "GroupHeader"));
    let address_text = child_text(entry_node, "Address").map(str::trim).unwrap_or_default();
    let offset_texts = parse_offsets(entry_node);
    let variable_type_text = child_text(entry_node, "VariableType");

    if group_header && address_text.is_empty() {
        return;
    }

    if address_text.is_empty() {
        *skipped = skipped.saturating_add(1);
        warnings.push(format!("{label}: missing <Address> and entry was skipped"));
        return;
    }

    let value_type = match map_ce_variable_type(variable_type_text) {
        Ok(value_type) => value_type,
        Err(reason) => {
            *skipped = skipped.saturating_add(1);
            warnings.push(format!("{label}: {reason}"));
            return;
        }
    };

    let (address, address_expression, mut expression_pointer_offsets) =
        match parse_ce_address_seed(address_text) {
            Ok(AddressSeed::Absolute {
                address,
                expression,
                pointer_offsets,
            }) => (address, Some(expression), pointer_offsets),
            Ok(AddressSeed::Expression {
                expression,
                pointer_offsets,
            }) => (0, Some(expression), pointer_offsets),
            Err(reason) => {
                *skipped = skipped.saturating_add(1);
                warnings.push(format!("{label}: {reason}"));
                return;
            }
        };

    let xml_pointer_offsets = if offset_texts.is_empty() {
        Vec::new()
    } else {
        match parse_pointer_offsets(&offset_texts) {
            Ok(offsets) => offsets,
            Err(reason) => {
                *skipped = skipped.saturating_add(1);
                warnings.push(format!("{label}: {reason}"));
                return;
            }
        }
    };

    if !expression_pointer_offsets.is_empty() && !xml_pointer_offsets.is_empty() {
        warnings.push(format!(
            "{label}: pointer offsets were found in both <Address> expression and <Offsets>; both chains were combined"
        ));
    }
    expression_pointer_offsets.extend(xml_pointer_offsets);
    let pointer_offsets = if expression_pointer_offsets.is_empty() {
        None
    } else {
        Some(expression_pointer_offsets)
    };

    let value = last_state_value(entry_node)
        .map(str::trim)
        .filter(|raw| !raw.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| default_value_for_type(&value_type));
    let frozen =
        parse_bool_flag(child_text(entry_node, "Active")) || last_state_activated(entry_node);

    let alias = if description.is_empty() {
        None
    } else {
        Some(description)
    };
    let entry_group_path = if group_path.is_empty() {
        None
    } else {
        Some(group_path.to_vec())
    };

    output.push(WatchEntry {
        address,
        address_expression,
        pointer_offsets,
        value_type,
        value,
        alias,
        group_path: entry_group_path,
        frozen,
    });
}

fn child_text<'a, 'input>(node: Node<'a, 'input>, tag: &str) -> Option<&'a str> {
    first_child_element(node, tag).and_then(|child| child.text())
}

fn first_child_element<'a, 'input>(
    node: Node<'a, 'input>,
    tag: &str,
) -> Option<Node<'a, 'input>> {
    node.children()
        .find(|child| child.is_element() && child.has_tag_name(tag))
}

fn parse_offsets(node: Node<'_, '_>) -> Vec<String> {
    let Some(offsets_node) = first_child_element(node, "Offsets") else {
        return Vec::new();
    };

    offsets_node
        .children()
        .filter(|child| child.is_element() && child.has_tag_name("Offset"))
        .filter_map(|child| child.text())
        .map(|raw| raw.trim().to_string())
        .filter(|raw| !raw.is_empty())
        .collect()
}

fn parse_bool_flag(raw: Option<&str>) -> bool {
    raw.map(|value| {
        let normalized = value.trim().to_ascii_lowercase();
        normalized == "1" || normalized == "true"
    })
    .unwrap_or(false)
}

fn strip_description_quotes(text: &str) -> &str {
    if text.len() >= 2 && text.starts_with('\"') && text.ends_with('\"') {
        &text[1..text.len().saturating_sub(1)]
    } else {
        text
    }
}

fn map_ce_variable_type(raw: Option<&str>) -> Result<ValueType, String> {
    let fallback = "4 bytes";
    let normalized = raw.unwrap_or(fallback).trim().to_ascii_lowercase();
    let compact: String = normalized
        .chars()
        .filter(|ch| !ch.is_whitespace() && *ch != '_' && *ch != '-')
        .collect();

    let value_type = match compact.as_str() {
        "byte" | "1byte" | "uint8" | "unsignedbyte" | "ubyte" => ValueType::U8,
        "int8" | "sbyte" | "signedbyte" => ValueType::I8,
        "2bytes" | "word" | "uint16" | "unsignedshort" | "ushort" => ValueType::U16,
        "int16" | "short" | "smallinteger" | "signedshort" | "sword" => ValueType::I16,
        "4bytes" | "dword" | "int32" | "int" | "integer" | "long" | "sdword" => ValueType::I32,
        "uint32" | "unsignedint" | "unsignedinteger" | "unsignedlong" | "ulong" => ValueType::U32,
        "8bytes" | "qword" | "int64" | "longlong" | "signedlonglong" | "sqword" => ValueType::I64,
        "uint64" | "unsignedlonglong" | "ulonglong" => ValueType::U64,
        "single" | "float" | "singleprecision" | "float32" => ValueType::F32,
        "double" | "doubleprecision" | "float64" => ValueType::F64,
        "string"
        | "asciistring"
        | "text"
        | "utf8string"
        | "unicodestring"
        | "widestring"
        | "utf16string"
        | "codepagestring" => ValueType::String,
        "bytearray" | "arrayofbyte" | "aob" => ValueType::ByteArray,
        "pointer" => ValueType::U64,
        "binary" => return Err("binary variable type is not supported and was skipped".into()),
        "custom" => return Err("custom variable type is not supported and was skipped".into()),
        "autoassembler" | "autoassemblerscript" => {
            return Err("auto-assembler script entries are not imported".into())
        }
        other => {
            return Err(format!(
                "unsupported CE variable type '{other}' and entry was skipped"
            ))
        }
    };

    Ok(value_type)
}

fn parse_pointer_offsets(raw_offsets: &[String]) -> Result<Vec<i64>, String> {
    let mut parsed = Vec::<i64>::with_capacity(raw_offsets.len());
    for token in raw_offsets {
        parsed.push(parse_offset_token(token)?);
    }
    Ok(parsed)
}

fn parse_offset_token(token: &str) -> Result<i64, String> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return Err("offset list contains an empty value".to_string());
    }

    let sign = if trimmed.starts_with('-') { -1_i64 } else { 1_i64 };
    let unsigned = trimmed.trim_start_matches(['+', '-']);
    let parsed_unsigned =
        parse_ce_number(unsigned).map_err(|_| format!("invalid pointer offset '{token}'"))? as i64;
    let parsed = sign.saturating_mul(parsed_unsigned);

    Ok(parsed)
}

fn parse_ce_address_seed(raw: &str) -> Result<AddressSeed, String> {
    let value = raw.trim();
    if value.is_empty() {
        return Err("address is empty".to_string());
    }

    if value.starts_with('+') || value.starts_with('-') {
        return Err("relative addresses are not supported".to_string());
    }

    if value.contains('*') {
        return Err("symbolic addresses with multiplication are not supported yet".to_string());
    }

    if value.contains('[') || value.contains(']') {
        let parsed = parse_pointer_address_expression(value)?;
        if let Ok(address) = parse_absolute_address(&parsed.base_expression) {
            return Ok(AddressSeed::Absolute {
                address,
                expression: parsed.base_expression,
                pointer_offsets: parsed.pointer_offsets,
            });
        }
        return Ok(AddressSeed::Expression {
            expression: parsed.base_expression,
            pointer_offsets: parsed.pointer_offsets,
        });
    }

    if let Ok(address) = parse_absolute_address(value) {
        return Ok(AddressSeed::Absolute {
            address,
            expression: value.to_string(),
            pointer_offsets: Vec::new(),
        });
    }

    if parse_module_expression(value).is_ok() {
        return Ok(AddressSeed::Expression {
            expression: value.to_string(),
            pointer_offsets: Vec::new(),
        });
    }

    Err("invalid address format".to_string())
}

struct ParsedPointerAddressExpression {
    base_expression: String,
    // CE-compatible pointer chain order (outer-most to inner-most).
    pointer_offsets: Vec<i64>,
}

fn parse_pointer_address_expression(raw: &str) -> Result<ParsedPointerAddressExpression, String> {
    let expression = raw.trim();
    if !expression.starts_with('[') {
        return Err("pointer address expression must start with '['".to_string());
    }

    let (base_expression, pointer_offsets) = parse_pointer_chain(expression)?;
    if pointer_offsets.is_empty() {
        return Err("pointer expression did not produce pointer offsets".to_string());
    }

    Ok(ParsedPointerAddressExpression {
        base_expression,
        pointer_offsets,
    })
}

fn parse_pointer_chain(raw: &str) -> Result<(String, Vec<i64>), String> {
    let value = raw.trim();
    if value.starts_with('[') {
        let (inner_expression, tail) = split_bracketed_expression(value)?;
        let (base_expression, mut inner_offsets) = parse_pointer_chain(inner_expression)?;
        let offset = parse_optional_trailing_offset(tail)?.unwrap_or(0);

        let mut offsets = vec![offset];
        offsets.append(&mut inner_offsets);
        return Ok((base_expression, offsets));
    }

    if parse_absolute_address(value).is_ok() || parse_module_expression(value).is_ok() {
        return Ok((value.to_string(), Vec::new()));
    }

    Err("invalid pointer base expression".to_string())
}

fn split_bracketed_expression(raw: &str) -> Result<(&str, &str), String> {
    let expression = raw.trim();
    if !expression.starts_with('[') {
        return Err("pointer expression must start with '['".to_string());
    }

    let mut depth = 0_i64;
    let mut closing_index: Option<usize> = None;
    for (index, ch) in expression.char_indices() {
        match ch {
            '[' => depth = depth.saturating_add(1),
            ']' => {
                depth -= 1;
                if depth < 0 {
                    return Err("unbalanced pointer brackets".to_string());
                }
                if depth == 0 {
                    closing_index = Some(index);
                    break;
                }
            }
            _ => {}
        }
    }

    let close = closing_index.ok_or_else(|| "missing closing bracket in pointer expression".to_string())?;
    let inner = expression[1..close].trim();
    if inner.is_empty() {
        return Err("pointer expression has an empty inner expression".to_string());
    }
    let tail = expression[close + 1..].trim();
    Ok((inner, tail))
}

fn parse_optional_trailing_offset(raw: &str) -> Result<Option<i64>, String> {
    let value = raw.trim();
    if value.is_empty() {
        return Ok(None);
    }
    if !(value.starts_with('+') || value.starts_with('-')) {
        return Err("pointer expression tail must be +offset or -offset".to_string());
    }

    let sign = if value.starts_with('-') { -1_i64 } else { 1_i64 };
    let unsigned = value.trim_start_matches(['+', '-']).trim();
    if unsigned.is_empty() {
        return Err("pointer expression offset is empty".to_string());
    }
    let parsed = parse_ce_number(unsigned)
        .map_err(|_| "invalid pointer expression offset".to_string())? as i64;
    Ok(Some(sign.saturating_mul(parsed)))
}

fn parse_absolute_address(value: &str) -> Result<u64, String> {
    if let Some(hex) = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).map_err(|_| "invalid hex address".to_string());
    }
    if let Some(hex) = value.strip_prefix('$') {
        return u64::from_str_radix(hex, 16).map_err(|_| "invalid hex address".to_string());
    }

    if value.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return u64::from_str_radix(value, 16)
            .or_else(|_| value.parse::<u64>())
            .map_err(|_| "invalid address format".to_string());
    }

    value
        .parse::<u64>()
        .map_err(|_| "invalid address format".to_string())
}

fn parse_ce_number(value: &str) -> Result<u64, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("empty number".to_string());
    }

    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .or_else(|| trimmed.strip_prefix('$'))
    {
        return u64::from_str_radix(hex, 16).map_err(|_| "invalid number".to_string());
    }

    if trimmed.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return u64::from_str_radix(trimmed, 16)
            .or_else(|_| trimmed.parse::<u64>())
            .map_err(|_| "invalid number".to_string());
    }

    trimmed.parse::<u64>().map_err(|_| "invalid number".to_string())
}

fn parse_module_expression(value: &str) -> Result<(String, i64), String> {
    let expression = value.trim();
    if expression.is_empty() {
        return Err("module expression is empty".to_string());
    }

    let operator_index = expression
        .char_indices()
        .skip(1)
        .find_map(|(index, ch)| (ch == '+' || ch == '-').then_some(index));

    let module_raw = operator_index
        .map(|index| &expression[..index])
        .unwrap_or(expression)
        .trim()
        .trim_matches('"')
        .trim();
    if module_raw.is_empty() {
        return Err("module name is empty".to_string());
    }

    let offset = if let Some(index) = operator_index {
        let offset_raw = expression[index..].trim();
        let sign = if offset_raw.starts_with('-') { -1_i64 } else { 1_i64 };
        let unsigned = offset_raw.trim_start_matches(['+', '-']).trim();
        let offset_unsigned =
            parse_ce_number(unsigned).map_err(|_| "invalid module offset".to_string())? as i64;
        sign.saturating_mul(offset_unsigned)
    } else {
        0
    };

    Ok((module_raw.to_string(), offset))
}

fn ce_variable_type(value_type: &ValueType) -> &'static str {
    match value_type {
        ValueType::I8 | ValueType::U8 => "Byte",
        ValueType::I16 | ValueType::U16 => "2 Bytes",
        ValueType::I32 | ValueType::U32 => "4 Bytes",
        ValueType::I64 | ValueType::U64 => "8 Bytes",
        ValueType::F32 => "Float",
        ValueType::F64 => "Double",
        ValueType::String => "String",
        ValueType::ByteArray => "Array of byte",
    }
}

fn format_ce_signed_number(value: i64) -> String {
    if value < 0 {
        format!("-{:X}", value.unsigned_abs())
    } else {
        format!("{:X}", value as u64)
    }
}

fn escape_xml_text(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn escape_xml_attr(raw: &str) -> String {
    escape_xml_text(raw)
        .replace('\"', "&quot;")
        .replace('\'', "&apos;")
}

fn last_state_value<'a, 'input>(entry: Node<'a, 'input>) -> Option<&'a str> {
    first_child_element(entry, "LastState").and_then(|node| node.attribute("Value"))
}

fn last_state_activated(entry: Node<'_, '_>) -> bool {
    first_child_element(entry, "LastState")
        .and_then(|node| node.attribute("Activated"))
        .map(|value| parse_bool_flag(Some(value)))
        .unwrap_or(false)
}

fn default_value_for_type(value_type: &ValueType) -> String {
    match value_type {
        ValueType::String => String::new(),
        ValueType::ByteArray => "00".to_string(),
        _ => "0".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_basic_ct_entries() {
        let xml = r#"
<CheatTable>
  <CheatEntries>
    <CheatEntry>
      <Description>"Money"</Description>
      <VariableType>4 Bytes</VariableType>
      <Address>22FA5CB22D4</Address>
      <LastState Value="1700" />
    </CheatEntry>
    <CheatEntry>
      <Description>"Health"</Description>
      <VariableType>Float</VariableType>
      <Address>0x17B39190010</Address>
    </CheatEntry>
  </CheatEntries>
</CheatTable>
"#;

        let result = parse_cheat_table_xml(xml).expect("ct should parse");
        assert_eq!(result.imported, 2);
        assert_eq!(result.skipped, 0);
        assert!(result.warnings.is_empty());
        assert_eq!(result.entries[0].alias.as_deref(), Some("Money"));
        assert_eq!(result.entries[0].value, "1700");
        assert_eq!(result.entries[0].address, 0x22FA5CB22D4);
        assert_eq!(result.entries[0].value_type, ValueType::I32);
        assert_eq!(result.entries[1].value_type, ValueType::F32);
    }

    #[test]
    fn imports_module_pointer_and_skips_auto_assembler_entries() {
        let xml = r#"
<CheatTable>
  <CheatEntries>
    <CheatEntry>
      <Description>"PtrEntry"</Description>
      <VariableType>4 Bytes</VariableType>
      <Address>Game.exe+1234</Address>
      <Offsets>
        <Offset>10</Offset>
      </Offsets>
    </CheatEntry>
    <CheatEntry>
      <Description>"AA Script"</Description>
      <VariableType>Auto Assembler</VariableType>
      <AssemblerScript>[ENABLE]</AssemblerScript>
    </CheatEntry>
  </CheatEntries>
</CheatTable>
"#;

        let result = parse_cheat_table_xml(xml).expect("ct should parse");
        assert_eq!(result.imported, 1);
        assert_eq!(result.skipped, 1);
        assert_eq!(
            result.entries[0].address_expression.as_deref(),
            Some("Game.exe+1234")
        );
        assert_eq!(
            result.entries[0].pointer_offsets.as_deref(),
            Some(&[16_i64][..])
        );
    }

    #[test]
    fn parses_module_address_without_offset() {
        let xml = r#"
<CheatTable>
  <CheatEntries>
    <CheatEntry>
      <Description>"ModuleOnly"</Description>
      <VariableType>4 Bytes</VariableType>
      <Address>Game.exe</Address>
      <Offsets>
        <Offset>10</Offset>
      </Offsets>
    </CheatEntry>
  </CheatEntries>
</CheatTable>
"#;

        let result = parse_cheat_table_xml(xml).expect("ct should parse");
        assert_eq!(result.imported, 1);
        assert_eq!(result.skipped, 0);
        assert_eq!(result.entries[0].address_expression.as_deref(), Some("Game.exe"));
        assert_eq!(
            result.entries[0].pointer_offsets.as_deref(),
            Some(&[16_i64][..])
        );
    }

    #[test]
    fn parses_nested_entries() {
        let xml = r#"
<CheatTable>
  <CheatEntries>
    <CheatEntry>
      <Description>"Group"</Description>
      <GroupHeader>1</GroupHeader>
      <CheatEntries>
        <CheatEntry>
          <Description>"Ammo"</Description>
          <VariableType>2 Bytes</VariableType>
          <Address>17B39190020</Address>
        </CheatEntry>
      </CheatEntries>
    </CheatEntry>
  </CheatEntries>
</CheatTable>
"#;

        let result = parse_cheat_table_xml(xml).expect("ct should parse");
        assert_eq!(result.imported, 1);
        assert_eq!(result.skipped, 0);
        assert_eq!(result.entries[0].alias.as_deref(), Some("Ammo"));
        assert_eq!(result.entries[0].value_type, ValueType::U16);
        assert_eq!(
            result.entries[0].group_path.as_deref(),
            Some(&["Group".to_string()][..])
        );
    }

    #[test]
    fn imports_pointer_offsets_for_absolute_base_address() {
        let xml = r#"
<CheatTable>
  <CheatEntries>
    <CheatEntry>
      <Description>"AmmoPtr"</Description>
      <VariableType>4 Bytes</VariableType>
      <Address>17B39190020</Address>
      <Offsets>
        <Offset>10</Offset>
        <Offset>20</Offset>
      </Offsets>
    </CheatEntry>
  </CheatEntries>
</CheatTable>
"#;

        let result = parse_cheat_table_xml(xml).expect("ct should parse");
        assert_eq!(result.imported, 1);
        assert_eq!(result.skipped, 0);
        assert_eq!(
            result.entries[0].pointer_offsets.as_deref(),
            Some(&[16_i64, 32_i64][..])
        );
    }

    #[test]
    fn build_and_parse_roundtrip_preserves_address_expression_and_offsets() {
        let source = vec![WatchEntry {
            address: 0,
            address_expression: Some("Game.exe+1234".to_string()),
            pointer_offsets: Some(vec![16, -8]),
            value_type: ValueType::I32,
            value: "999".to_string(),
            alias: Some("Money".to_string()),
            group_path: Some(vec!["Player".to_string(), "Stats".to_string()]),
            frozen: true,
        }];

        let xml = build_cheat_table_xml(&source).expect("xml should build");
        assert!(xml.contains("<Active>1</Active>"));
        assert!(xml.contains("Activated=\"1\""));
        let parsed = parse_cheat_table_xml(&xml).expect("xml should parse");

        assert_eq!(parsed.imported, 1);
        assert_eq!(parsed.skipped, 0);
        assert_eq!(parsed.entries[0].alias.as_deref(), Some("Money"));
        assert_eq!(
            parsed.entries[0].address_expression.as_deref(),
            Some("Game.exe+1234")
        );
        assert_eq!(parsed.entries[0].pointer_offsets.as_deref(), Some(&[16, -8][..]));
        assert_eq!(
            parsed.entries[0].group_path.as_deref(),
            Some(&["Player".to_string(), "Stats".to_string()][..])
        );
        assert!(parsed.entries[0].frozen);
    }

    #[test]
    fn parses_additional_ce_variable_type_aliases() {
        let xml = r#"
<CheatTable>
  <CheatEntries>
    <CheatEntry>
      <Description>"SignedByte"</Description>
      <VariableType>Int8</VariableType>
      <Address>17B39190000</Address>
    </CheatEntry>
    <CheatEntry>
      <Description>"UnsignedInteger"</Description>
      <VariableType>Unsigned Integer</VariableType>
      <Address>17B39190010</Address>
    </CheatEntry>
    <CheatEntry>
      <Description>"WideText"</Description>
      <VariableType>Unicode String</VariableType>
      <Address>17B39190020</Address>
    </CheatEntry>
  </CheatEntries>
</CheatTable>
"#;

        let result = parse_cheat_table_xml(xml).expect("ct should parse");
        assert_eq!(result.imported, 3);
        assert_eq!(result.skipped, 0);
        assert_eq!(result.entries[0].value_type, ValueType::I8);
        assert_eq!(result.entries[1].value_type, ValueType::U32);
        assert_eq!(result.entries[2].value_type, ValueType::String);
    }

    #[test]
    fn build_writes_group_headers_for_grouped_entries() {
        let entries = vec![WatchEntry {
            address: 0x1234,
            address_expression: None,
            pointer_offsets: None,
            value_type: ValueType::I32,
            value: "1".to_string(),
            alias: Some("Health".to_string()),
            group_path: Some(vec!["Player".to_string(), "Stats".to_string()]),
            frozen: false,
        }];

        let xml = build_cheat_table_xml(&entries).expect("xml should build");
        assert!(xml.contains("<GroupHeader>1</GroupHeader>"));
        assert!(xml.contains("<Description>\"Player\"</Description>"));
        assert!(xml.contains("<Description>\"Stats\"</Description>"));
        assert!(xml.contains("<Description>\"Health\"</Description>"));
    }

    #[test]
    fn imports_active_flag_from_entry_or_last_state() {
        let xml = r#"
<CheatTable>
  <CheatEntries>
    <CheatEntry>
      <Description>"FrozenByActive"</Description>
      <VariableType>4 Bytes</VariableType>
      <Address>17B39190020</Address>
      <Active>1</Active>
      <LastState Value="777" />
    </CheatEntry>
    <CheatEntry>
      <Description>"FrozenByLastState"</Description>
      <VariableType>4 Bytes</VariableType>
      <Address>17B39190030</Address>
      <LastState Value="888" Activated="true" />
    </CheatEntry>
  </CheatEntries>
</CheatTable>
"#;

        let result = parse_cheat_table_xml(xml).expect("ct should parse");
        assert_eq!(result.imported, 2);
        assert!(result.entries[0].frozen);
        assert!(result.entries[1].frozen);
    }

    #[test]
    fn parses_pointer_chain_from_address_expression() {
        let xml = r#"
<CheatTable>
  <CheatEntries>
    <CheatEntry>
      <Description>"Money"</Description>
      <VariableType>4 Bytes</VariableType>
      <Address>[[Game.exe+1234]+0x20]+8</Address>
      <LastState Value="9000" />
    </CheatEntry>
  </CheatEntries>
</CheatTable>
"#;

        let result = parse_cheat_table_xml(xml).expect("ct should parse");
        assert_eq!(result.imported, 1);
        assert_eq!(result.skipped, 0);
        assert_eq!(result.entries[0].address_expression.as_deref(), Some("Game.exe+1234"));
        assert_eq!(result.entries[0].pointer_offsets.as_deref(), Some(&[8, 32][..]));
    }

    #[test]
    fn combines_pointer_offsets_from_address_expression_and_offsets_node() {
        let xml = r#"
<CheatTable>
  <CheatEntries>
    <CheatEntry>
      <Description>"Ammo"</Description>
      <VariableType>4 Bytes</VariableType>
      <Address>[Game.exe+500]+4</Address>
      <Offsets>
        <Offset>8</Offset>
        <Offset>10</Offset>
      </Offsets>
    </CheatEntry>
  </CheatEntries>
</CheatTable>
"#;

        let result = parse_cheat_table_xml(xml).expect("ct should parse");
        assert_eq!(result.imported, 1);
        assert_eq!(result.skipped, 0);
        assert!(result
            .warnings
            .iter()
            .any(|warning| warning.contains("both <Address> expression and <Offsets>")));
        assert_eq!(result.entries[0].address_expression.as_deref(), Some("Game.exe+500"));
        assert_eq!(result.entries[0].pointer_offsets.as_deref(), Some(&[4, 8, 16][..]));
    }

    #[test]
    fn supports_codepage_string_alias() {
        let xml = r#"
<CheatTable>
  <CheatEntries>
    <CheatEntry>
      <Description>"LocalizedName"</Description>
      <VariableType>CodePage String</VariableType>
      <Address>17B39190020</Address>
    </CheatEntry>
  </CheatEntries>
</CheatTable>
"#;

        let result = parse_cheat_table_xml(xml).expect("ct should parse");
        assert_eq!(result.imported, 1);
        assert_eq!(result.skipped, 0);
        assert_eq!(result.entries[0].value_type, ValueType::String);
    }

    #[test]
    fn skips_auto_assembler_script_alias() {
        let xml = r#"
<CheatTable>
  <CheatEntries>
    <CheatEntry>
      <Description>"Script"</Description>
      <VariableType>Auto Assembler Script</VariableType>
      <Address>17B39190020</Address>
      <AssemblerScript>[ENABLE]</AssemblerScript>
    </CheatEntry>
  </CheatEntries>
</CheatTable>
"#;

        let result = parse_cheat_table_xml(xml).expect("ct should parse");
        assert_eq!(result.imported, 0);
        assert_eq!(result.skipped, 1);
        assert!(result
            .warnings
            .iter()
            .any(|warning| warning.contains("auto-assembler script entries are not imported")));
    }
}
