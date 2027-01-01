"""Specialize the disposable OpenWrt bridge for the pinned Mieru wire schema.

Keep the bridge's projection and Mieru's validators, but avoid linking the
protobuf reflection runtime and the rest of the Mieru client into the router.
"""

import json
import os
from pathlib import Path
import re
import subprocess
import sys


MIERU = "github.com/enfein/mieru/v3"


def module_dir(bridge):
    sums = (bridge / "go.sum").read_text().splitlines()
    module = json.loads(subprocess.check_output(
        ["go", "mod", "download", "-json", MIERU],
        cwd=bridge, env=dict(os.environ, GOWORK="off"),
    ))
    version = module["Version"]
    if (module["Path"] != MIERU
            or f"{MIERU} {version} {module['Sum']}" not in sums
            or f"{MIERU} {version}/go.mod {module['GoModSum']}" not in sums):
        raise ValueError(f"expected {MIERU} {version} pinned in bridge/go.sum")
    return Path(module["Dir"])


def go_function(source, name):
    # Top-level declarations in gofmt output end at an unindented brace.
    match = re.search(rf"^func {name}\(.*?^\}}$", source, re.M | re.S)
    if not match:
        raise ValueError(f"missing Go function {name}")
    return match.group()


def replace_once(source, old, new):
    if source.count(old) != 1:
        raise ValueError(f"expected exactly one occurrence of {old.splitlines()[0]!r}")
    return source.replace(old, new)


def local_types(source, package):
    source, count = re.subn(rf"\b{package}\.(?=[A-Z])", "", source)
    if not count:
        raise ValueError(f"expected references to {package} in Go source")
    return source


def adapt_projection(source):
    imports = [
        f'"{MIERU}/apis/trafficpattern"',
        f'mierupb "{MIERU}/pkg/appctl/appctlpb"',
        f'"{MIERU}/pkg/cipher"',
        '"google.golang.org/protobuf/proto"',
        '"google.golang.org/protobuf/reflect/protoreflect"',
    ]
    for spec in imports:
        source = replace_once(source, f"\t{spec}\n", "")
    for name in ("messageHasUnknownFields", "protobufValueHasUnknownFields"):
        source = replace_once(source, go_function(source, name), "")
    replacements = {
        "if err := proto.Unmarshal(decoded, config); err != nil {": "if !config.appendWire(decoded) {",
        "if messageHasUnknownFields(config.ProtoReflect()) {": "if !config.enumsValid() {",
        "trafficpattern.Validate(pattern)": "validateOriginalPattern(pattern)",
        "proto.Marshal(pattern)": "encodePattern(pattern)",
        "cipher.HashPassword(": "originalPasswordHash(",
    }
    for old, new in replacements.items():
        source = replace_once(source, old, new)
    return local_types(source, "mierupb")


def declarations(pattern, text):
    """Reject schema syntax we cannot represent instead of skipping fields."""
    leftover = re.sub(pattern, "", text).strip()
    if leftover:
        raise ValueError(f"unsupported Mieru schema: {leftover.splitlines()[0]}")
    return re.findall(pattern, text)


def generate_schema(schema):
    schema = re.sub(r"//[^\n]*", "", schema)
    schema = re.sub(r"(?m)^\s*(?:syntax|package|import|option)\s+[^;]+;", "", schema)
    enums, messages = {}, {}
    for category, name, body in declarations(r"(enum|message)\s+(\w+)\s*\{([^{}]*)\}", schema):
        if category == "enum":
            enums[name] = declarations(r"(\w+)\s*=\s*(\d+);", body)
        else:
            fields = declarations(r"(optional|repeated)\s+(\w+)\s+(\w+)\s*=\s*(\d+);", body)
            messages[name] = sorted(fields, key=lambda field: int(field[-1]))

    for name, values in enums.items():
        yield f"type {name} int32"
        for key, number in values:
            yield f"const {name}_{key} {name} = {number}"
        labels = ",".join(f'{number}:"{key}"' for key, number in values)
        yield f"var {name}_name = map[int32]string{{{labels}}}"
        yield f"func (v {name}) String() string {{ return {name}_name[int32(v)] }}"
    for name, fields in messages.items():
        yield from generate_message(name, fields, messages, enums)


def generate_message(name, fields, messages, enums):
    members, getters, cases, checks, encoders = [], [], [], [], []
    for cardinality, kind, field, number in fields:
        repeated = cardinality == "repeated"
        nested = kind in messages
        varint = kind in enums or kind in ("bool", "int32")
        if not (nested or kind == "string" or (varint and not repeated)):
            raise ValueError(f"unsupported Mieru field {name}.{field}: {cardinality} {kind}")

        field = field[0].upper() + field[1:]
        ref = f"m.{field}"
        value = ("[]" if repeated else "") + ("*" if nested else "") + kind
        if nested or repeated:
            members.append(f"{field} {value}")
            getter = f"if m == nil {{ return nil }}; return {ref}"
        else:
            members.append(f"{field} *{kind}")
            getter = f"if m != nil && {ref} != nil {{ return *{ref} }}; var zero {kind}; return zero"
        getters.append(f"func (m *{name}) Get{field}() {value} {{ {getter} }}")

        wire = "Varint" if varint else "Bytes"
        cases.append(f"""case {number}:
            if wire != protowire.{wire}Type {{ return false }}
            x,k := protowire.Consume{wire}(b)
            if k < 0 {{ return false }}
            b = b[k:]""")
        if nested and repeated:
            cases.append(f"v := new({kind}); if !v.appendWire(x) {{ return false }}")
            checks.append(f"for _,c := range {ref} {{ if !c.enumsValid() {{ return false }} }}")
        elif nested:
            # Singular submessages merge across occurrences. Validate enums
            # after the merge because later scalar values replace earlier ones.
            cases.append(f"if {ref} == nil {{ {ref} = new({kind}) }}; if !{ref}.appendWire(x) {{ return false }}")
            checks.append(f"if {ref} != nil && !{ref}.enumsValid() {{ return false }}")
        elif kind == "string":
            cases.append("if !utf8.Valid(x) { return false }; v := string(x)")
        elif kind == "bool":
            cases.append("v := x != 0")
        else:
            cases.append(f"v := {kind}(x)")
            if kind in enums:
                checks.append(f"if {ref} != nil {{ if _,ok := {kind}_name[int32(*{ref})]; !ok {{ return false }} }}")
        if repeated:
            cases.append(f"{ref} = append({ref},v)")
        elif not nested:
            cases.append(f"{ref} = &v")

        encoders.append(f"for _,v := range {ref} {{" if repeated else f"if {ref} != nil {{ v := {ref}")
        encoders.append(f"b = protowire.AppendTag(b,{number},protowire.{wire}Type)")
        if nested:
            encoders.append("b = protowire.AppendBytes(b,v.toWire())")
        elif kind == "string":
            encoders.append(f"b = protowire.AppendString(b,{'v' if repeated else '*v'})")
        elif kind == "bool":
            encoders.append("if *v { b = protowire.AppendVarint(b,1) } else { b = protowire.AppendVarint(b,0) }")
        else:
            encoders.append("b = protowire.AppendVarint(b,uint64(*v))")
        encoders.append("}")

    yield f"type {name} struct {{"
    yield from members
    yield "}"
    yield from getters
    yield f"""func (m *{name}) appendWire(b []byte) bool {{
        for len(b) > 0 {{
            num,wire,n := protowire.ConsumeTag(b)
            if n < 0 {{ return false }}
            b = b[n:]
            switch num {{"""
    yield from cases
    yield "default: return false\n}}\nreturn true\n}"
    yield f"func (m *{name}) enumsValid() bool {{"
    yield "\n".join(checks)
    yield "return true\n}"
    yield f"func (m *{name}) toWire() []byte {{ var b []byte"
    yield from encoders
    yield "return b\n}"


def generate_wire(module):
    proto = module / "pkg/appctl/proto"
    schemas = [(proto / name).read_text() for name in ("clientcfg.proto", "base.proto")]
    pattern = (module / "apis/trafficpattern/config.go").read_text()
    cipher = (module / "pkg/cipher/api.go").read_text()
    copyrights = {source.splitlines()[0] for source in [*schemas, pattern, cipher]}
    yield from sorted(copyrights)
    yield pattern.split("\n", 1)[1].split("package trafficpattern")[0].rstrip()
    yield """
// Generated from the pinned Mieru ClientConfig schema. Do not edit.
package main
import (
    "crypto/sha256"
    "encoding/hex"
    "fmt"
    "google.golang.org/protobuf/encoding/protowire"
    "unicode/utf8"
)"""
    yield from generate_schema("\n".join(schemas))
    yield "func encodePattern(x *TrafficPattern) ([]byte,error) { return x.toWire(),nil }"

    # Take only the validation functions and constants, excluding runtime
    # generation of implicit settings and the cipher package's initializers.
    constants, = re.findall(r"^const \(.*?^\)$", pattern, re.M | re.S)
    yield constants
    validate = local_types(go_function(pattern, "Validate"), "appctlpb")
    yield replace_once(validate, "func Validate(", "func validateOriginalPattern(")
    for name in ("validateTCPFragment", "validateNoncePattern", "validatePaddingPattern", "validateLowEntropyPattern"):
        yield local_types(go_function(pattern, name), "appctlpb") + "\n"
    yield replace_once(go_function(cipher, "HashPassword"), "func HashPassword(", "func originalPasswordHash(")


def gofmt(source):
    return subprocess.check_output(["gofmt"], input=source.encode())


def main(bridge):
    projection = bridge / "mieru.go"
    adapted = gofmt(adapt_projection(projection.read_text()))
    wire = gofmt("\n".join(generate_wire(module_dir(bridge))) + "\n")
    (bridge / "sce_client_wire.go").write_bytes(wire)
    projection.write_bytes(adapted)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
