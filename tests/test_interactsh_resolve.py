"""Interactsh binary yalniz --interactsh-path veya PATH'ten cozulur; cwd aranmaz."""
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
    assert InteractshClient()._resolve_candidates(str(exe)) == [str(exe.absolute())]
