//! Read the wire shape of a Deserialize type without constructing a host, policy or sample file.
//! Each pass follows one path through Serde's struct, map and sequence visitors. At the end
//! of the path the requested type is the result; no dummy value has to pass validation.
use anyhow::{bail, Result};
use serde::de::{self, value, DeserializeOwned, IntoDeserializer, Visitor};
use serde_json::{json, Value};
use std::fmt;

#[derive(Debug)]
enum Shape {
    Object(&'static [&'static str]),
    List(Box<Shape>),
    Dict(Box<Shape>),
    Optional(Box<Shape>),
    Scalar(Value),
    Error(String),
}

impl fmt::Display for Shape {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Shape {}
impl de::Error for Shape {
    fn custom<T: fmt::Display>(message: T) -> Self {
        Self::Error(message.to_string())
    }
}

#[derive(Clone, Copy)]
struct Probe<'a>(&'a [&'static str]);

impl<'de> IntoDeserializer<'de, Shape> for Probe<'_> {
    type Deserializer = Self;
    fn into_deserializer(self) -> Self {
        self
    }
}

impl Probe<'_> {
    fn wrap(self, inner: Shape, wrap: fn(Box<Shape>) -> Shape) -> Shape {
        if self.0.is_empty() {
            wrap(Box::new(inner))
        } else {
            inner
        }
    }
}

impl<'de> de::Deserializer<'de> for Probe<'_> {
    type Error = Shape;

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Shape> {
        let Some((&key, rest)) = self.0.split_first() else {
            return Err(Shape::Object(fields));
        };
        visitor.visit_map(value::MapDeserializer::new(std::iter::once((
            key,
            Probe(rest),
        ))))
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Shape> {
        visitor
            .visit_some(self)
            .map_err(|s| self.wrap(s, Shape::Optional))
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Shape> {
        visitor
            .visit_seq(value::SeqDeserializer::new(std::iter::once(self)))
            .map_err(|s| self.wrap(s, Shape::List))
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Shape> {
        // Also a valid key for the custom publishAuth deserializer.
        visitor
            .visit_map(value::MapDeserializer::new(std::iter::once(("1", self))))
            .map_err(|s| self.wrap(s, Shape::Dict))
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _: &'static str,
        variants: &'static [&'static str],
        _: V,
    ) -> Result<V::Value, Shape> {
        Err(Shape::Scalar(json!({"enum": variants})))
    }

    fn deserialize_string<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Shape> {
        Err(Shape::Scalar(json!({"type": "string"})))
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Shape> {
        self.deserialize_string(visitor)
    }

    fn deserialize_bool<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Shape> {
        Err(Shape::Scalar(json!({"type": "boolean"})))
    }

    fn deserialize_u16<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Shape> {
        Err(Shape::Scalar(
            json!({"type": "integer", "minimum": 0, "maximum": u16::MAX}),
        ))
    }

    fn deserialize_u32<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Shape> {
        Err(Shape::Scalar(
            json!({"type": "integer", "minimum": 0, "maximum": u32::MAX}),
        ))
    }

    fn deserialize_u64<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Shape> {
        Err(Shape::Scalar(json!({"type": "integer", "minimum": 0})))
    }

    // Untagged unions, custom parsers and serde_yaml::Value are constrained by the YAML layer.
    fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Shape> {
        Err(Shape::Scalar(json!({})))
    }

    serde::forward_to_deserialize_any! {
        i8 i16 i32 i64 i128 u8 u128 f32 f64 char bytes byte_buf unit unit_struct
        newtype_struct tuple tuple_struct identifier ignored_any
    }
}

fn render<T: DeserializeOwned>(shape: Shape, path: &mut Vec<&'static str>) -> Result<Value> {
    Ok(match shape {
        Shape::Object(fields) => {
            let mut properties = serde_json::Map::new();
            let mut required = Vec::new();
            for &field in fields {
                path.push(field);
                let child = probe::<T>(path)?;
                if !matches!(child, Shape::Optional(_)) {
                    required.push(field);
                }
                properties.insert(field.into(), render::<T>(child, path)?);
                path.pop();
            }
            json!({"type": "object", "additionalProperties": false, "properties": properties, "required": required})
        }
        Shape::List(item) => json!({"type": "array", "items": render::<T>(*item, path)?}),
        Shape::Dict(item) => {
            json!({"type": "object", "additionalProperties": render::<T>(*item, path)?})
        }
        Shape::Optional(inner) => render::<T>(*inner, path)?,
        Shape::Scalar(value) => value,
        Shape::Error(message) => bail!("deriving schema at {}: {message}", path.join(".")),
    })
}

fn probe<T: DeserializeOwned>(path: &[&'static str]) -> Result<Shape> {
    match T::deserialize(Probe(path)) {
        Err(shape) => Ok(shape),
        Ok(_) => bail!("expected a type at {}", path.join(".")),
    }
}

pub(super) fn schema_for<T: DeserializeOwned>() -> Result<Value> {
    render::<T>(probe::<T>(&[])?, &mut Vec::new())
}
