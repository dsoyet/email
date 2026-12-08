"""Freeze the compatible CPython 3.13 Linux x86_64 wheels from uv.lock."""

import json
from pathlib import Path
import subprocess
import tomllib
from urllib.parse import urlsplit

from packaging.requirements import Requirement
from packaging.tags import compatible_tags, cpython_tags
from packaging.utils import parse_wheel_filename

root = Path(__file__).resolve().parents[1]
platforms = [f"manylinux_2_{n}_x86_64" for n in range(28, 4, -1)] + [
    "manylinux2014_x86_64", "manylinux2010_x86_64", "manylinux1_x86_64",
]
ordered = list(cpython_tags((3, 13), platforms=platforms)) + list(compatible_tags((3, 13), "cp313", platforms))
ranks = {tag: i for i, tag in reversed(list(enumerate(ordered)))}
env = {"os_name": "posix", "sys_platform": "linux", "platform_system": "Linux",
       "platform_machine": "x86_64", "implementation_name": "cpython",
       "platform_python_implementation": "CPython", "python_version": "3.13", "python_full_version": "3.13.18"}
export = subprocess.run(["uv","export","--locked","--no-dev","--no-emit-project","--no-hashes","--no-header"],
                        cwd=root, capture_output=True, text=True, check=True).stdout
lock = tomllib.loads((root / "uv.lock").read_text())
packages = {(item["name"], item["version"]): item for item in lock["package"]}
manifest = []
for line in export.splitlines():
    if not line.strip() or line.lstrip().startswith("#"):
        continue
    req = Requirement(line)
    if req.marker and not req.marker.evaluate(env):
        continue
    version = next(iter(req.specifier)).version
    options = []
    for wheel in packages[(req.name,version)]["wheels"]:
        filename = Path(urlsplit(wheel["url"]).path).name
        tags = parse_wheel_filename(filename)[3] & ranks.keys()
        if tags:
            options.append((min(ranks[tag] for tag in tags),filename,wheel))
    if not options:
        raise ValueError(f"No compatible locked wheel for {req.name}=={version}")
    _, filename, wheel = min(options, key=lambda entry: entry[0])
    manifest.append({"name": filename, "url": wheel["url"], "sha256": wheel["hash"].split(":")[1]})
(root / "deploy" / "wheels-linux-x86_64.json").write_text(json.dumps(manifest, indent=2)+"\n", encoding="utf-8", newline="\n")
