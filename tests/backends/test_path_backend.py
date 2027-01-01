from nabit.lib.backends.path import PathCollectionTask
from inline_snapshot import snapshot
from ..utils import filter_str

def test_ds_store_ignored(tmp_path):
    """Test that files in ignore_patterns are ignored when copying directories"""
    # Setup source directory
    source_dir = tmp_path / "test_dir"
    source_dir.mkdir()
    (source_dir / ".DS_Store").write_text("ignored")
    (source_dir / "test.txt").write_text("included")

    # Setup destination directory
    dest_dir = tmp_path / "output"
    dest_dir.mkdir()

    # Test copying
    response = PathCollectionTask(path=str(source_dir)).collect(dest_dir)
    assert filter_str(response, path=tmp_path) == snapshot("""\
{
  "request": {
    "ignore_patterns": [
      ".*"
    ]
  },
  "response": {
    "path": "test_dir",
    "success": true
  }
}\
""")

    # Verify results
    assert not (dest_dir / "test_dir/.DS_Store").exists()
    assert (dest_dir / "test_dir/test.txt").read_text() == "included"

def test_output_parameter(tmp_path):
    """Test that the output parameter is respected when copying"""
    # Setup source directory
    source_dir = tmp_path / "test_dir"
    source_dir.mkdir()
    (source_dir / "test.txt").write_text("test content")

    # Setup destination directory
    dest_dir = tmp_path / "output"
    dest_dir.mkdir()

    # Test copying with custom output name
    response = PathCollectionTask(
        path=str(source_dir),
        output="custom_name"
    ).collect(dest_dir)
    
    assert filter_str(response, path=tmp_path) == snapshot("""\
{
  "request": {
    "ignore_patterns": [
      ".*"
    ]
  },
  "response": {
    "path": "custom_name",
    "success": true
  }
}\
""")

    # Verify results
    assert (dest_dir / "custom_name").is_dir()
    assert (dest_dir / "custom_name/test.txt").read_text() == "test content"

def test_nested_file_output(tmp_path):
    source = tmp_path / "data.csv"
    source.write_text("a,b")
    files = tmp_path / "files"
    files.mkdir()
    task = PathCollectionTask(source, output="reports/2026/table.csv")
    assert task.collect(files)["response"] == {"success": True, "path": "reports/2026/table.csv"}
    assert (files / "reports/2026/table.csv").read_text() == "a,b"

    source.write_text("c,d")
    second = task.collect(files)["response"]
    assert second["success"]
    assert (files / second["path"]).parent == files / "reports/2026"
    assert (files / second["path"]).read_text() == "c,d"
    assert (files / "reports/2026/table.csv").read_text() == "a,b"


def test_nested_file_output_hard_link(tmp_path):
    source = tmp_path / "original"
    source.write_text("contents")
    files = tmp_path / "files"
    files.mkdir()
    task = PathCollectionTask(source, output="raw/data.txt", hard_links=True)
    assert task.collect(files)["response"] == {"success": True, "path": "raw/data.txt"}
    assert (files / "raw/data.txt").samefile(source)


def test_nested_output_requires_a_parent_in_the_bag(tmp_path):
    source = tmp_path / "original"
    source.write_text("contents")
    files = tmp_path / "files"
    files.mkdir()
    for output in ["../other/data.txt", tmp_path / "other/data.txt"]:
        result = PathCollectionTask(source, output=output).collect(files)
        assert not result["response"]["success"]
        assert not (tmp_path / "other").exists()
