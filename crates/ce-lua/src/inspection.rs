use super::{lua_error, snapshots};
use ce_core::{inspect::*, *};
use mlua::{Lua, MultiValue, Table, Value};

fn single(mut args: MultiValue) -> mlua::Result<Value> {
    if args.len() != 1 {
        return Err(lua_error("expected exactly one argument"));
    }
    Ok(args.pop_front().expect("one argument"))
}
fn address(value: Value) -> mlua::Result<String> {
    match value {
        Value::Integer(n) => Ok(format!("0x{:016X}", n as u64)),
        Value::String(s) => Ok(s.to_str()?.to_string()),
        _ => Err(lua_error("address must be an integer or address string")),
    }
}
fn request(options: Value, kind: InspectKind) -> mlua::Result<InspectRequest> {
    let Value::Table(table) = options else {
        return Err(lua_error("inspection options must be a table"));
    };
    let copy = table.clone();
    let mut json = snapshots::to_json(Value::Table(copy), 0)?;
    for name in ["address", "base"] {
        let value: Value = table.get(name)?;
        if !matches!(value, Value::Nil) {
            json[name] = address(value)?.into();
        }
    }
    serde_json::from_value::<InspectOptions>(json)
        .map_err(lua_error)?
        .request(kind)
        .map_err(lua_error)
}
fn report(lua: &Lua, report: InspectReport) -> mlua::Result<Value> {
    let mut json = serde_json::to_value(report).map_err(lua_error)?;
    // Lua has no null array element. False keeps the byte array dense and its length exact.
    for byte in json["bytes"].as_array_mut().expect("report bytes") {
        if byte.is_null() {
            *byte = false.into();
        }
    }
    snapshots::to_lua(lua, json)
}
pub(crate) fn register(lua: &Lua, context: ScriptContext) -> mlua::Result<()> {
    let cer: Table = lua.globals().get("cer")?;
    let memory = lua.create_table()?;
    for (name, kind) in [
        ("dump", InspectKind::Dump),
        ("disasm", InspectKind::Disasm),
        ("instruction", InspectKind::Instruction),
    ] {
        let ctx = context.clone();
        memory.set(
            name,
            lua.create_function(move |lua, args: MultiValue| {
                let request = request(single(args)?, kind)?;
                report(
                    lua,
                    inspect(Some(&ctx), &request, &ctx.cancel).map_err(lua_error)?,
                )
            })?,
        )?;
    }
    cer.set("memory", memory)?;
    for (name, size_only) in [("disassemble", false), ("getInstructionSize", true)] {
        let ctx = context.clone();
        lua.globals().set(
            name,
            lua.create_function(move |lua, args: MultiValue| {
                let request = InspectOptions {
                    address: Some(address(single(args)?)?),
                    ..Default::default()
                }
                .request(InspectKind::Instruction)
                .map_err(lua_error)?;
                match inspect(Some(&ctx), &request, &ctx.cancel) {
                    Ok(report) if report.complete && report.instructions.len() == 1 => {
                        let instruction = &report.instructions[0];
                        let value = if size_only {
                            Value::Integer(instruction.length as i64)
                        } else {
                            Value::String(
                                lua.create_string(instruction.ce_text(report.architecture))?,
                            )
                        };
                        Ok((value, Value::Nil))
                    }
                    Ok(report) => Ok((
                        Value::Nil,
                        Value::String(lua.create_string(format!(
                            "{:?} at 0x{:016X}",
                            report.stop_reason, report.next_address
                        ))?),
                    )),
                    Err(Error::InspectionArgument(message)) => Err(lua_error(message)),
                    Err(error) => Ok((
                        Value::Nil,
                        Value::String(lua.create_string(error.to_string())?),
                    )),
                }
            })?,
        )?;
    }
    lua.globals().set(
        "splitDisassembledString",
        lua.create_function(|_, args: MultiValue| {
            let Value::String(text) = single(args)? else {
                return Err(lua_error("disassembled text must be a string"));
            };
            split_disassembled(text.to_str()?.as_ref()).map_err(lua_error)
        })?,
    )?;
    Ok(())
}

#[cfg(test)]
#[path = "inspection_tests.rs"]
mod tests;
