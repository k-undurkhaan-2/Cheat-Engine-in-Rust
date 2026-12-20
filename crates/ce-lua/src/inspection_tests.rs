use super::*;
use std::sync::Arc;

struct Memory;
impl MemoryAccess for Memory {
    fn pid(&self) -> u32 {
        1
    }
    fn pointer_width(&self) -> usize {
        8
    }
    fn is_alive(&self) -> bool {
        true
    }
    fn regions(&self) -> Result<Vec<MemoryRegion>> {
        Ok(vec![])
    }
    fn modules(&self) -> Result<Vec<ModuleInfo>> {
        Ok(vec![])
    }
    fn read_into(&self, address: u64, bytes: &mut [u8]) -> Result<usize> {
        if address == 0x1000 {
            bytes[0] = 0x90;
            Ok(1)
        } else {
            Ok(0)
        }
    }
    fn write(&self, _: u64, _: &[u8]) -> Result<usize> {
        panic!("inspection must not write")
    }
    fn allocate(&self, _: usize, _: Option<u64>, _: PageProtection) -> Result<u64> {
        panic!("inspection must not allocate")
    }
    fn protect(&self, _: u64, _: usize, _: PageProtection) -> Result<()> {
        panic!("inspection must not change protection")
    }
}
#[test]
fn structured_sources_and_ce_queries_preserve_precision_and_failure_contracts() {
    let lua = Lua::new();
    lua.globals()
        .set("cer", lua.create_table().unwrap())
        .unwrap();
    let context = ScriptContext::new(Arc::new(Memory));
    register(&lua, context).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("offline bytes.bin");
    std::fs::write(&path, [0x90, 0xc3]).unwrap();
    lua.globals()
        .set("raw_path", path.to_string_lossy().as_ref())
        .unwrap();
    lua.load(r#"
        local d = cer.memory.dump{bytes='90 C3', arch='x64', base='FFFF000000000001', length=4}
        assert(d.address == '0xFFFF000000000001' and not d.complete)
        assert(#d.bytes == 4 and d.bytes[1] == 144 and d.bytes[3] == false)
        local a = cer.memory.disasm{bytes='90 C3', arch='x86', base=4096}
        local b = cer.memory.disasm{file=raw_path, arch='x86', base=4096}
        assert(a.complete and b.complete and a.stop_reason == 'end_of_input')
        assert(a.instructions[2].address == b.instructions[2].address)
        assert(a.instructions[2].text == b.instructions[2].text)
        assert(cer.memory.instruction{address=4096}.instructions[1].length == 1)
        local text, err = disassemble(4096)
        assert(text == '0000000000001000 - 90 - nop' and err == nil)
        assert(getInstructionSize('1000') == 1)
        local extra, opcode, bytes, address = splitDisassembledString(text .. ' : detail')
        assert(extra == 'detail' and opcode == 'nop' and bytes == '90' and address == '0000000000001000')
        local value, failure = disassemble(4097)
        assert(value == nil and type(failure) == 'string')
        value, failure = getInstructionSize(4097)
        assert(value == nil and type(failure) == 'string')
        assert(not pcall(disassemble, {}))
        assert(not pcall(disassemble, 4096, 1))
        assert(not pcall(getInstructionSize, 1.5))
        assert(not pcall(splitDisassembledString, 'bad'))
        assert(not pcall(cer.memory.dump, {bytes='90'}))
        assert(not pcall(cer.memory.dump, {bytes='90',arch='x64',base=1.5}))
        assert(not pcall(cer.memory.dump, {bytes='90',arch='x64',base=0,unknown=true}))
    "#).exec().unwrap();
}
