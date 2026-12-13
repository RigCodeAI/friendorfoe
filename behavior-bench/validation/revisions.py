"""Build the committed detection cores in isolation without modifying the checkout."""

import concurrent.futures
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
REVISIONS = (
    "86e46da1c2ebdbe9d4266d5e09c6e5a2a788663b",
    "334b60f8e1a4b5a8c6d54ae0e5c6970f01be4a28",
    "4436a158186464aeabc23920adc7d179d90ad63f",
    "32e24e931b442cde74cddbd3b2f68560783e86f3",
    "ba295d404db8bc271e2a5cacc34800eb0427775f",
    "c2bdd1842af736a6ddc724f96fd6ad716fad864a",
    "4fa599c92616d0db13b39d452804d8f392595286",
)


def build(directory):
    def compile_one(stage):
        path = directory / str(stage)
        path.mkdir()
        tree = subprocess.check_output(
            ["git", "archive", REVISIONS[stage], "crates/friendorfoe/src"], cwd=ROOT
        )
        subprocess.run(["tar", "-xf", "-"], cwd=path, input=tree, check=True)
        rust = ["rustc", "--edition=2021", "-O", "-Funsafe-code"]
        subprocess.run(
            rust
            + [
                "--cfg",
                'feature="test-util"',
                "--crate-name",
                "friendorfoe",
                "--crate-type=rlib",
                "crates/friendorfoe/src/lib.rs",
            ],
            cwd=path,
            check=True,
        )
        args = ["--cfg", "with_size"] if stage >= 5 else []
        subprocess.run(
            rust
            + args
            + [
                "--extern",
                "friendorfoe=libfriendorfoe.rlib",
                str(HERE / "replay.rs"),
                "-o",
                "replay",
            ],
            cwd=path,
            check=True,
        )
        return path / "replay"

    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        return list(pool.map(compile_one, range(len(REVISIONS))))
