"""Mode dispatch for the single root launcher."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    mode = args.pop(0) if args and not args[0].startswith('-') else 'sdk'
    if mode == 'friend-arm':
        from tools.friend_capture import main as friend_main
        sys.argv = ['friend_capture.py', 'arm', *args]
        return friend_main()
    if mode == 'character':
        from tools.capture_character import main as character_main
        sys.argv = ['capture_character.py', *args]
        return character_main()
    if mode not in {'sdk', 'default', 'aes', 'gameplay', 'friend'}:
        print('未知模式；运行 run_inject.bat help 查看用法。', file=sys.stderr)
        return 2
    from tools.ebon_cli import main as cli_main
    selection = ROOT / '.work/native-build-directory.txt'
    build = Path(selection.read_text(encoding='utf-8').strip()) if selection.is_file() else ROOT/'build'
    return cli_main(['inject-and-dump', '--mode', mode, '--injector', str(build/'EbonDebugInject.exe'),
                     '--dumper', str(build/'EbonDumper.dll'), *args])


if __name__ == '__main__':
    raise SystemExit(main())
