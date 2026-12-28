// CI-only Python<->WASM Sealed v1 interop helper (Phase 3.3,
// #342). Loads the committed @nexusq/wasm package exactly as
// shipped (site/playground/pkg, under official provenance);
// nothing is recompiled. Line protocol on stdin/stdout; only
// public keys, artifacts and test plaintext cross as hex.
// The WASM recipient private key never leaves this process.
//
// Commands:
//   generate            -> "pk <hex>"
//   open <ctx> <hex>    -> "ok <plaintext-hex>" | "err"
//   seal <ctx> <pkhex> <plaintext-hex> -> "ok <artifact-hex>" | "err"
//   quit                -> "quit", then closes stdin/stdout and exits
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { createInterface } from "node:readline";
import { pathToFileURL } from "node:url";

const pkgJs = process.argv[2];
if (!pkgJs) {
  console.error("usage: sealed_wasm_interop.mjs <path-to-nexusq_wasm.js>");
  process.exit(2);
}
const wasm = await import(pathToFileURL(pkgJs).href);
const wasmBytes = readFileSync(join(dirname(pkgJs), "nexusq_wasm_bg.wasm"));
await wasm.default({ module_or_path: wasmBytes });

let recipient = null;
const hex = (bytes) => Buffer.from(bytes).toString("hex");
const unhex = (text) => new Uint8Array(Buffer.from(text, "hex"));

const rl = createInterface({ input: process.stdin });
for await (const line of rl) {
  const [command, ...rest] = line.trim().split(" ");
  try {
    if (command === "generate") {
      if (recipient) recipient.free();
      recipient = wasm.WasmSealedRecipientKeyPair.generate();
      console.log(`pk ${hex(recipient.public_key())}`);
    } else if (command === "open") {
      const [context, artifactHex] = rest;
      const opened = recipient.open(context, unhex(artifactHex));
      console.log(`ok ${hex(opened)}`);
    } else if (command === "seal") {
      const [context, pkHex, plaintextHex] = rest;
      const artifact = wasm.sealed_seal(unhex(pkHex), context, unhex(plaintextHex));
      console.log(`ok ${hex(artifact)}`);
    } else if (command === "quit") {
      // Explicit reply, flushed before closing, so Python never
      // waits on a line that will not come. Closing readline and
      // destroying stdin releases the event loop; without this
      // the process stays alive after the break (deadlock).
      await new Promise((resolve) => process.stdout.write("quit\n", resolve));
      rl.close();
      process.stdin.destroy();
      break;
    } else {
      console.log("err");
    }
  } catch {
    // No error detail crosses: rejection is the only signal.
    console.log("err");
  }
}
if (recipient) recipient.free();
