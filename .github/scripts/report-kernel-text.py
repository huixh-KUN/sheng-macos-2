"""Report the native kernel's __TEXT layout using the locked XnuPrelink reader."""

import argparse
import json
import re
from pathlib import Path
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kernel", type=Path)
    parser.add_argument("--prelink-kit", type=Path, required=True)
    parser.add_argument("--prelink-log", type=Path)
    parser.add_argument("--build-prefix", help="Count occurrences of this prefix without reporting its value")
    args = parser.parse_args()
    sys.path.insert(0, str(args.prelink_kit.resolve()))
    from kc_image import Image

    data = args.kernel.read_bytes()
    image = Image(data)
    if image.entries:
        image = Image(data, image.entries["com.apple.kernel"][1])
    text = next(segment for segment in image.segments if segment["name"] == "__TEXT")
    sections = sorted(
        (section for section in image.sections if section["segment"] == "__TEXT" and section["size"]),
        key=lambda section: section["va"],
    )
    end_of_commands = max(offset + size for _, offset, size in image.commands) - image.at
    report = {
        "image_kind": "fileset kernel" if image.at else "native kernel",
        "segment_bytes": text["size"],
        "file_backed_bytes": text["filesize"],
        "header_and_commands_bytes": end_of_commands,
        "used_bytes": max(
            (section["va"] + section["size"] - text["va"] for section in sections),
            default=text["size"],
        ),
        "sections": [
            {"name": section["name"], "offset": section["va"] - text["va"], "bytes": section["size"]}
            for section in sections
        ],
    }
    if args.build_prefix:
        prefix = args.build_prefix.encode()
        report["build_prefix_occurrences"] = {
            section["name"]: image.read(section["va"], section["size"]).count(prefix)
            for section in sections if section["name"] in {"__cstring", "__os_log"}
        }
    if args.prelink_log and args.prelink_log.is_file():
        match = re.search(
            r"No room for (0x[0-9a-f]+) bytes in __PRELINK_TEXT: "
            r"the largest free run is (0x[0-9a-f]+) bytes",
            args.prelink_log.read_text(encoding="utf-8", errors="replace"),
        )
        if match:
            report["prelink_text"] = {
                "required_bytes": int(match[1], 16),
                "largest_free_run_bytes": int(match[2], 16),
            }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
