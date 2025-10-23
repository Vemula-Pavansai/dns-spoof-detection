import os
import tempfile
from src.main import active_check_file
from types import SimpleNamespace
from src.storage import init_db, export_csv

def test_active_check_file_sample(tmp_path, monkeypatch):
    # create a small hosts file with a harmless entry
    hosts_file = tmp_path / "hosts.txt"
    hosts_file.write_text("example.com\nlocalhost\n")
    out_csv = tmp_path / "out.csv"
    args = SimpleNamespace(file=str(hosts_file), output=str(out_csv))
    # initialize DB (in default path)
    init_db()
    active_check_file(args)
    # export exists if called; just ensure function ran (no exception)
    # Clean up DB file if desired
