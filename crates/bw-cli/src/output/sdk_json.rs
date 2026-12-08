//! SDK vault views in the JSON shape this CLI printed before SDK 4.0.
//!
//! SDK 4.0 (sdk-internal `7d5b101029`) marks its vault views
//! `skip_serializing_none`, so an absent field vanishes instead of printing as
//! `null` the way the TypeScript CLI does, and it adds fields 3.0 never printed.
//! serde still reports every skipped field through `skip_field`, so the
//! serializer here writes `null` at that point; the 4.0-only keys are then
//! removed.

use serde::ser::{self, Serialize, Serializer};
use serde_json::{Map, Value};

type Result<T> = serde_json::Result<T>;

/// Keys SDK 4.0 added to the views this CLI prints.
const SDK4_ONLY_KEYS: &[&str] = &[
    "partial",
    "httpAuthenticationEnabled",
    "hasEnabledAccessRule",
];

pub fn vault_json(data: impl Serialize) -> Result<Value> {
    let mut value = data.serialize(NullForSkipped)?;
    strip(&mut value);
    Ok(value)
}

fn strip(value: &mut Value) {
    match value {
        Value::Object(map) => {
            // SDK 3.0 already omitted an absent `attachmentDecryptionFailures`.
            map.retain(|key, v| {
                !SDK4_ONLY_KEYS.contains(&key.as_str())
                    && !(key == "attachmentDecryptionFailures" && v.is_null())
            });
            map.values_mut().for_each(strip);
        }
        Value::Array(items) => items.iter_mut().for_each(strip),
        _ => {}
    }
}

/// `serde_json::to_value`, except a field skipped by `skip_serializing_if`
/// becomes `null` instead of disappearing.
struct NullForSkipped;

macro_rules! forward {
    ($($method:ident($ty:ty)),* $(,)?) => {$(
        fn $method(self, v: $ty) -> Result<Value> {
            serde_json::value::Serializer.$method(v)
        }
    )*};
}

impl Serializer for NullForSkipped {
    type Ok = Value;
    type Error = serde_json::Error;
    type SerializeSeq = Seq;
    type SerializeTuple = Seq;
    type SerializeTupleStruct = Seq;
    type SerializeTupleVariant = Variant<Seq>;
    type SerializeMap = Object;
    type SerializeStruct = Object;
    type SerializeStructVariant = Variant<Object>;

    forward!(
        serialize_bool(bool),
        serialize_i8(i8),
        serialize_i16(i16),
        serialize_i32(i32),
        serialize_i64(i64),
        serialize_i128(i128),
        serialize_u8(u8),
        serialize_u16(u16),
        serialize_u32(u32),
        serialize_u64(u64),
        serialize_u128(u128),
        serialize_f32(f32),
        serialize_f64(f64),
        serialize_char(char),
        serialize_str(&str),
        serialize_bytes(&[u8]),
    );

    fn serialize_none(self) -> Result<Value> {
        Ok(Value::Null)
    }

    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<Value> {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<Value> {
        Ok(Value::Null)
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<Value> {
        Ok(Value::Null)
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
    ) -> Result<Value> {
        Ok(Value::String(variant.to_string()))
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<Value> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<Value> {
        Ok(tagged(variant, value.serialize(self)?))
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<Seq> {
        Ok(Seq(Vec::with_capacity(len.unwrap_or(0))))
    }

    fn serialize_tuple(self, len: usize) -> Result<Seq> {
        self.serialize_seq(Some(len))
    }

    fn serialize_tuple_struct(self, _name: &'static str, len: usize) -> Result<Seq> {
        self.serialize_seq(Some(len))
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Variant<Seq>> {
        Ok(Variant {
            variant,
            inner: self.serialize_seq(Some(len))?,
        })
    }

    fn serialize_map(self, _len: Option<usize>) -> Result<Object> {
        Ok(Object::default())
    }

    fn serialize_struct(self, _name: &'static str, _len: usize) -> Result<Object> {
        Ok(Object::default())
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<Variant<Object>> {
        Ok(Variant {
            variant,
            inner: Object::default(),
        })
    }
}

fn tagged(variant: &str, value: Value) -> Value {
    Value::Object(Map::from_iter([(variant.to_string(), value)]))
}

struct Seq(Vec<Value>);

impl ser::SerializeSeq for Seq {
    type Ok = Value;
    type Error = serde_json::Error;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<()> {
        self.0.push(value.serialize(NullForSkipped)?);
        Ok(())
    }

    fn end(self) -> Result<Value> {
        Ok(Value::Array(self.0))
    }
}

impl ser::SerializeTuple for Seq {
    type Ok = Value;
    type Error = serde_json::Error;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<()> {
        ser::SerializeSeq::serialize_element(self, value)
    }

    fn end(self) -> Result<Value> {
        ser::SerializeSeq::end(self)
    }
}

impl ser::SerializeTupleStruct for Seq {
    type Ok = Value;
    type Error = serde_json::Error;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<()> {
        ser::SerializeSeq::serialize_element(self, value)
    }

    fn end(self) -> Result<Value> {
        ser::SerializeSeq::end(self)
    }
}

#[derive(Default)]
struct Object {
    map: Map<String, Value>,
    key: Option<String>,
}

impl ser::SerializeMap for Object {
    type Ok = Value;
    type Error = serde_json::Error;

    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<()> {
        // JSON object keys are strings; serde_json writes numeric keys as text.
        self.key = Some(match serde_json::to_value(key)? {
            Value::String(key) => key,
            other => other.to_string(),
        });
        Ok(())
    }

    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<()> {
        let key = self
            .key
            .take()
            .ok_or_else(|| ser::Error::custom("map value serialized before its key"))?;
        self.map.insert(key, value.serialize(NullForSkipped)?);
        Ok(())
    }

    fn end(self) -> Result<Value> {
        Ok(Value::Object(self.map))
    }
}

impl ser::SerializeStruct for Object {
    type Ok = Value;
    type Error = serde_json::Error;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<()> {
        self.map
            .insert(key.to_string(), value.serialize(NullForSkipped)?);
        Ok(())
    }

    fn skip_field(&mut self, key: &'static str) -> Result<()> {
        self.map.insert(key.to_string(), Value::Null);
        Ok(())
    }

    fn end(self) -> Result<Value> {
        Ok(Value::Object(self.map))
    }
}

struct Variant<T> {
    variant: &'static str,
    inner: T,
}

impl ser::SerializeTupleVariant for Variant<Seq> {
    type Ok = Value;
    type Error = serde_json::Error;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<()> {
        ser::SerializeSeq::serialize_element(&mut self.inner, value)
    }

    fn end(self) -> Result<Value> {
        Ok(tagged(self.variant, ser::SerializeSeq::end(self.inner)?))
    }
}

impl ser::SerializeStructVariant for Variant<Object> {
    type Ok = Value;
    type Error = serde_json::Error;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<()> {
        ser::SerializeStruct::serialize_field(&mut self.inner, key, value)
    }

    fn skip_field(&mut self, key: &'static str) -> Result<()> {
        ser::SerializeStruct::skip_field(&mut self.inner, key)
    }

    fn end(self) -> Result<Value> {
        Ok(tagged(self.variant, ser::SerializeStruct::end(self.inner)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::input::parse_item_input;
    use bitwarden_collections::collection::CollectionView;

    fn item() -> Value {
        let cipher = parse_item_input(
            r#"{"type":1,"name":"Item","notes":null,"favorite":false,"login":{"username":"user","password":null,"uris":[],"totp":null}}"#,
        )
        .unwrap();
        vault_json(&cipher).unwrap()
    }

    #[test]
    fn absent_fields_print_as_null() {
        let item = item();
        assert_eq!(item.get("notes"), Some(&Value::Null));
        assert_eq!(item["login"].get("password"), Some(&Value::Null));
        assert_eq!(item["login"].get("totp"), Some(&Value::Null));
    }

    #[test]
    fn fields_new_in_sdk_4_are_not_printed() {
        let item = item();
        assert!(item.get("partial").is_none());
        assert!(item["login"].get("httpAuthenticationEnabled").is_none());

        let collection: CollectionView = serde_json::from_value(serde_json::json!({
            "id": null,
            "organizationId": "6f9a1c3e-2b4d-4e8f-9a7b-1c2d3e4f5a6b",
            "name": "Engineering",
            "externalId": null,
            "hidePasswords": false,
            "readOnly": false,
            "manage": true,
            "type": 0,
            "hasEnabledAccessRule": true
        }))
        .unwrap();
        let collection = vault_json(&collection).unwrap();
        assert!(collection.get("hasEnabledAccessRule").is_none());
        assert_eq!(collection.get("externalId"), Some(&Value::Null));
    }

    #[test]
    fn attachment_decryption_failures_stays_omitted_when_absent() {
        assert!(item().get("attachmentDecryptionFailures").is_none());
    }
}
