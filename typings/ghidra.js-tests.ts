/// <reference types="node" />

const assert = require('assert');

const domainFile = currentProgram.getDomainFile();

assert.equal(currentProgram.getName(), 'yes');
assert.equal(domainFile.getPathname(), '/yes');
assert.equal(currentProgram.getExecutableFormat(), 'Mac OS X Mach-O');
assert.equal(currentProgram.getLanguageID().getIdAsString(), 'AARCH64:LE:64:AppleSilicon');
assert.equal(currentProgram.getCompilerSpec().getCompilerSpecID().getIdAsString(), 'default');

// Functions, addresses and the long-to-bigint conversion.
const functionManager = currentProgram.getFunctionManager();
const entry = currentProgram.getAddressFactory().getAddress('0x100000');
const fn = functionManager.getFunctionAt(entry);
const fnName: string = fn.getName();
const offset: bigint = fn.getEntryPoint().getOffset();
const count: number = functionManager.getFunctionCount();
const modification: bigint = currentProgram.getModificationNumber();
currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(0x100000);
currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(0x100000n);

// Java iterators and iterables work with for...of.
for (const f of functionManager.getFunctions(true)) {
  f.getName();
}
for (const range of currentProgram.getMemory()) {
  range.getMinAddress();
}
const blocks = currentProgram.getMemory().getBlocks();
blocks.map((block) => block.getName());

// Classes by name: static members and constructors.
const SourceType = JavaHelper.getClass('ghidra.program.model.symbol.SourceType');
fn.setName('main', SourceType.USER_DEFINED);
const DecompInterface = JavaHelper.getClass('ghidra.app.decompiler.DecompInterface');
const decompiler = new DecompInterface();
decompiler.openProgram(currentProgram);
const decompiled: string = decompiler.decompileFunction(fn, 30, currentAPI.getMonitor()).getDecompiledFunction().getC();
const CodeUnit = JavaHelper.getClass('ghidra.program.model.listing.CodeUnit');
currentProgram.getListing().setComment(entry, CodeUnit.PLATE_COMMENT, 'entry point');

// Script globals.
const args: string[] = ARGV;
currentAPI.getFunctionAt(entry);

// Old names still work.
const legacy: import('./index').GhidraFunctionManager = functionManager;

// @ts-expect-error: Program has no getGhidraFunctionManager
currentProgram.getGhidraFunctionManager();
// @ts-expect-error: getOffset gives a bigint
const notANumber: number = fn.getEntryPoint().getOffset();
