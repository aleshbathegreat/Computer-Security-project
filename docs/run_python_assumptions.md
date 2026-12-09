# `run_python` Sandbox & Audit Hook Assumptions

## What `sys.addaudithook` Catches
- **Python-level `open` events inside the child process:** The wrapper installed in `TrialSandbox.execute_tool` registers `sys.addaudithook` and logs `open` events (path arguments) to `_audit_open.jsonl`, capturing files opened via Python's `open()` builtin or standard-library file helpers that pass through `sys.audit("open", ...)`.
- **Workspace file creation and modification:** Before and after running the script inside the isolated temporary workspace (`self.root`), `TrialSandbox` compares filenames and file `mtime`s (`before_files` / `before_mtimes` vs. `after_files`), propagating active labels to created or modified files.

## What Escapes or Is Approximated
1. **Subprocesses spawned by the script:** Child processes launched via `subprocess`, `os.system`, or `os.popen` do not automatically share in-memory Python audit state unless they also execute wrapped Python; external binaries (`cat`, `curl`, `7z`, etc.) are not governed by Python audit hooks.
2. **`ctypes` / native C extensions / syscalls:** Direct C/native calls (`ctypes`, `cffi`, compiled shared libraries) that invoke OS syscalls (`openat`, `socket`, `write`) without triggering Python's `sys.audit("open")` hook can bypass Python-level `open` logging.
3. **Network calls:** Raw sockets (`socket.socket`), `urllib`, or `requests` inside `run_python` are not intercepted by a mocked `open_socket` tool hook unless network access is disabled or restricted at the container/OS/sandbox layer.
4. **Writes or reads outside the workspace:** Paths outside `self.root` are outside the workspace diff (`os.listdir(self.root)`), relying on path handling and temporary workspace isolation rather than kernel-level seccomp/namespaces.
5. **Value tracking approximation (`"value (fingerprint)"`):** Substring/fingerprint matching tracks literal/hashed values rather than full dynamic taint or information-flow analysis across arbitrary arithmetic, control flow, or semantic summaries.