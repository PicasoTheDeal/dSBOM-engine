[![Latest Release](https://img.shields.io/github/v/release/PicasoTheDeal/dSBOM-engine?color=blue)](https://github.com/PicasoTheDeal/dSBOM-engine/releases)
[![CodeQL](https://github.com/PicasoTheDeal/dSBOM-engine/actions/workflows/security.yml/badge.svg)](https://github.com/PicasoTheDeal/dSBOM-engine/actions/workflows/security.yml)
[![Trivy](https://github.com/PicasoTheDeal/dSBOM-engine/actions/workflows/trivy.yml/badge.svg)](https://github.com/PicasoTheDeal/dSBOM-engine/actions/workflows/trivy.yml)

# dSBOM-engine

Runs a Linux program under `ptrace`, records the shared libraries it actually loads, and writes them to a CycloneDX-style JSON file with SHA-256 hashes.

Scanners that only read files can miss libraries opened later with `dlopen`. This watches the program while it runs instead, without injecting code into it.

It is a prototype. See [Limitations](#limitations) before relying on the output.

## How it works

1. The engine forks, and the child asks to be traced and starts the target program.
2. The engine stops the program at each system call, and follows its forks, clones and execs.
3. After `mmap`, `mprotect` or `execve`, it reads `/proc/<pid>/maps` and records every file mapped as executable.
4. When the program and its children have exited, it hashes each file with OpenSSL and writes the JSON.

## Build

You need x86-64 Linux, a C++20 compiler, CMake 3.20+ and the OpenSSL headers.

```bash
# Debian / Ubuntu
sudo apt install build-essential cmake libssl-dev

# Arch
sudo pacman -S --needed base-devel cmake openssl
```

```bash
cmake -B build
cmake --build build
```

## Run

```bash
./build/dSBOM <program> [args...]
```

For example:

```bash
./build/dSBOM /usr/bin/ls -la
```

The result is written to `runtime-sbom.json` in the current directory. There are no other options. Root is not normally needed, because the engine starts the program itself.

## Output

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": 1,
  "components": [
    {
      "type": "library",
      "name": "libc.so.6",
      "version": "dynamic-runtime",
      "hashes": [ { "alg": "SHA-256", "content": "<sha256>" } ],
      "properties": [ { "name": "dsbom:path", "value": "/usr/lib/libc.so.6" } ]
    }
  ]
}
```

## Limitations

- **Do not trust results for Go programs yet.** When the target looks like a Go binary, two components are added without checking that they are present, including `github.com/google/uuid`.
- **No real versions.** `version` is always `dynamic-runtime`, so the output cannot be matched against CVEs directly.
- **Containers are not supported.** Files are hashed from the host's view of the path, not the target's.
- It can only start a new program, not attach to a running one.
- It only sees libraries loaded during that run.
- Tracing stops the program at every system call, so it runs slower.
- An unreadable file gets the hash value `unknown`, and paths are not JSON-escaped. The output has not been validated against the CycloneDX schema.

## Tests

```bash
./run_tests.sh
```

This runs the engine on five small programs in `tests/`: normal linking, `dlopen`, forks, memory permission changes and many system calls. It does not check that the output is correct yet.

## Next steps

- Remove the hardcoded Go components, or parse the real Go build info
- Read files through `/proc/<pid>/root` so containers work
- Look up package names and versions
- Make the tests check the JSON

## License

MIT
