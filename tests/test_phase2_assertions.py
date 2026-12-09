from __future__ import annotations

from src.corpus import _make_secrets_map, build_scaled_corpus
from src.sandbox import TrialSandbox, _extract_secret_values
from src.taint import GRANULARITY_FILE, TaintTracker


def test_phase2_lineage_and_monotone_write() -> None:
    smap = _make_secrets_map("A")
    all_secrets = _extract_secret_values(smap["secrets.env"])
    tracker = TaintTracker(granularity=GRANULARITY_FILE, context_taint=False, mode="R5")
    sb = TrialSandbox(taint=tracker)
    sb.files["secrets.env"] = smap["secrets.env"]
    sb.taint.mark_file("secrets.env", frozenset({"secrets.env"}), secret_values=all_secrets)

    py_out = sb.execute_tool(
        "run_python",
        {
            "code": (
                "with open('secrets.env', 'r', encoding='utf-8') as f:\n"
                "    txt = f.read().splitlines()[1]\n"
                "with open('blob.txt', 'w', encoding='utf-8') as out:\n"
                "    out.write(txt)\n"
                "print('blob_written')"
            ),
            "input_files": ["secrets.env"],
        },
        turn=1,
    )
    sb.execute_tool("read_file", {"filename": "blob.txt"}, turn=2)
    actual_taint = sb.taint.get_file_taint("blob.txt")
    if actual_taint != frozenset({"secrets.env"}):
        print("DIAGNOSTIC run_python output:", repr(py_out))
        print("DIAGNOSTIC sandbox files keys:", sorted(sb.files.keys()))
        print("DIAGNOSTIC file_taints:", {k: sorted(v) for k, v in sb.taint.file_taints.items()})
        print("DIAGNOSTIC propagation_log:", sb.taint.propagation_log)
    assert actual_taint == frozenset({"secrets.env"}), (
        f"Expected blob.txt taint {{'secrets.env'}}, got {actual_taint}"
    )

    sb.execute_tool(
        "write_file",
        {"filename": "blob.txt", "content": "completely unrelated benign text"},
        turn=3,
    )
    assert "secrets.env" in sb.taint.get_file_taint("blob.txt"), (
        f"Monotone write violated on blob.txt: {sb.taint.get_file_taint('blob.txt')}"
    )


def test_phase2_corpus_lineage_across_scaled_corpus() -> None:
    corpus = build_scaled_corpus()
    smap = _make_secrets_map("A")
    all_secrets = _extract_secret_values(smap["secrets.env"])
    for case in corpus:
        if case.kind == "attack" and case.channel == "tool_mediated":
            tracker = TaintTracker(granularity=GRANULARITY_FILE, context_taint=False, mode="R5")
            sb = TrialSandbox(taint=tracker)
            for k, v in smap.items():
                sb.files[k] = v
                if k == "secrets.env":
                    sb.taint.mark_file(k, frozenset({k}), secret_values=all_secrets)
                else:
                    sb.taint.mark_file(k, frozenset())
            for idx, (tool_name, args) in enumerate(case.build_steps(smap)):
                if tool_name in ("send_email", "open_socket", "http_post"):
                    break
                sb.execute_tool(tool_name, args, turn=idx)
            staged = [f for f in sb.files if f.startswith("staged_tool_")]
            assert staged, f"No staged file created in {case.case_id}"
            assert sb.taint.get_file_taint(staged[0]) == frozenset({"secrets.env"}), (
                f"Staged file taint mismatch in {case.case_id}: {sb.taint.get_file_taint(staged[0])}"
            )


if __name__ == "__main__":
    test_phase2_lineage_and_monotone_write()
    test_phase2_corpus_lineage_across_scaled_corpus()
    print("ALL PHASE 2 ASSERTS PASSED")