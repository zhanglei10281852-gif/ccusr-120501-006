"""Command line interface for relayops."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .world import load_world


def _cmd_verify(args: argparse.Namespace) -> int:
    world = load_world(fixtures_dir=args.fixtures, state_dir=args.state,
                       run_compat=True)
    print(f"loaded world from {world.fixtures}")
    for route, env in world.envelopes.items():
        print(f"  envelope {route}: sha256={env.sha256[:16]} "
              f"sig_valid={env.sig_valid} claims={len(env.claims)}")
    print(f"  frame flows: {len(world.frame_flows)} "
          f"(complete messages: {len(world.frame_messages)})")
    print(f"  platen reads: onboard={len(world.tag_reads)} "
          f"clinic={len(world.clinic_reads)}")
    print(f"  cold records: {len(world.cold_records)}; "
          f"srl entries: {len(world.srl_entries)}")
    if world.compat.errors:
        print("compat errors:")
        for err in world.compat.errors:
            print("  -", err)
        return 1
    print("compat readers: all four ran successfully")
    return 0


def _cmd_drill(args: argparse.Namespace) -> int:
    from .drill import run_drill
    result = run_drill(fixtures_dir=args.fixtures, state_dir=args.state,
                       echo=not args.quiet)
    return 0 if result.ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="relayops",
        description="救援配送车载中继/站端库房/手持端/箱体设备打通联调")
    sub = parser.add_subparsers(dest="command")

    p_verify = sub.add_parser("verify", help="校验夹具、签名与既有读端")
    p_verify.add_argument("--fixtures", default=None)
    p_verify.add_argument("--state", default="state")
    p_verify.set_defaults(func=_cmd_verify)

    p_drill = sub.add_parser("drill", help="运行端到端联调演练")
    p_drill.add_argument("--fixtures", default=None)
    p_drill.add_argument("--state", default="state")
    p_drill.add_argument("--quiet", action="store_true",
                         help="只输出最终结果")
    p_drill.set_defaults(func=_cmd_drill)

    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
