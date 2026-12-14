"""Interactsh binary yalniz --interactsh-path veya PATH'ten cozulur; cwd aranmaz."""
import os
import pytest

from modules.interactsh_client import InteractshClient


def test_cwd_binary_is_not_picked_up(tmp_path, monkeypatch):
    (tmp_path / "interactsh-client.exe").write_text("planted")
    (tmp_path / "interactsh-client").write_text("planted")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", "")
    with pytest.raises(FileNotFoundError):
        InteractshClient()


def test_explicit_path_is_used(tmp_path):
    exe = tmp_path / "interactsh-client"
    exe.write_text("x")
    assert InteractshClient(str(exe)).candidate_paths == [str(exe.absolute())]


def test_path_dir_binary_is_found_but_dot_is_ignored(tmp_path, monkeypatch):
    bin_dir, work = tmp_path / "bin", tmp_path / "work"
    bin_dir.mkdir()
    work.mkdir()
    (bin_dir / "interactsh-client").write_text("ok")
    (work / "interactsh-client.exe").write_text("planted")
    monkeypatch.chdir(work)
    monkeypatch.setenv("PATH", os.pathsep.join([".", str(work), str(bin_dir)]))
    assert InteractshClient().candidate_paths == [str((bin_dir / "interactsh-client").absolute())]
