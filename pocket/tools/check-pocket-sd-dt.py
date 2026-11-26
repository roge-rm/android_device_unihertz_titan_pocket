#!/usr/bin/env python3
"""Check the microSD host on the first-boot board and in the kernel config; no phone access.

Decompiles artifacts/firstboot-5.10/board/keyboard.dtb (and keyboard-modem-on.dtb) and checks, per SD_CARD_PORT.md:
- /msdc@11240000 is okay as mediatek,mt6771-mmc with the mediatek,mt8183-mmc fallback, with the stock reg, the
  msdc1_top block at 0x11e10000 as its second reg, SPI 78 level low, and none of the 4.14 MTK properties or children
- its clocks are topckgen msdc30_1_sel, infracfg_ao MSDC1_CG and MSDC1_SCK_CG (source, hclk, source_cg), with
  msdc30_1_sel on msdcpll_d2, and the IDs match the 5.10 mt6771-clk.h
- high speed only: cap-sd-highspeed, 50 MHz, 4 bit, no sd-uhs-* or mmc-* modes, no-mmc, no-sdio
- vmmc is MT6358 vmch and vqmmc is vmc, held at 3.0 V; card detect polls (broken-cd), with no cd-gpios
- the default and state_uhs pin states: GPIO 29 to 34 function 1, drive 3, SMT, CMD/DAT pulled up and CLK pulled down
  with R1R0 = 10, and nothing for GPIO 3
- /1000b000.pinctrl has iocfg1 at 0x11e80000, the IOCFG block of those pins
- mmc1 in /aliases, no __symbols__ entry under the node, /msdc1_top and /msdc1_ins disabled
- the kernel .config has MMC_MTK, MMC_BLOCK, exFAT, VFAT and the NLS tables, mtk-sd.o is built and is the only
  built driver matching the node's compatibles
Writes evidence/kernel-upgrade/sd-dt-check.json.
"""
import pocket_paths
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parent.parent
BULK = pocket_paths.build_root()
BOARDS = [BULK / 'artifacts/firstboot-5.10/board/keyboard.dtb', BULK / 'artifacts/firstboot-5.10/board/keyboard-modem-on.dtb']
BUILD = BULK / 'kernel-firstboot-5.10-enforcing'
U = ROOT / 'tools/kernel-source/upgrade-5.10'
DTC = ROOT / 'tools/kernel-build-config/upgrade-5.10/scripts/dtc/dtc'
RECORD = ROOT / 'evidence/kernel-upgrade/sd-dt-check.json'
MSDC = '/msdc@11240000'
PIO = '/1000b000.pinctrl'
PHANDLES = {'pio': 0x1b, 'infracfg_ao': 0x15, 'topckgen': 0x44, 'vmch': 0x1c, 'vmc': 0x1d}
CLOCK_IDS = {'TOP_MUX_MSDC30_1': 10, 'TOP_MSDCPLL_D2': 87, 'INFRACFG_AO_MSDC1_CG': 30, 'INFRACFG_AO_MSDC1_SCK_CG': 41}
CMD_DAT = [0x1f01, 0x2001, 0x2201, 0x2101, 0x1e01]   # GPIO 31 CMD, 32 DAT0, 34 DAT1, 33 DAT2, 30 DAT3, function 1
CLK = [0x1d01]                                       # GPIO 29 CLK, function 1
R1R0_10 = 102                                        # MTK_PUPD_SET_R1R0_10
MTK_ONLY = {'index', 'clk_src', 'pinctl', 'pinctl_sdr104', 'pinctl_sdr50', 'pinctl_ddr50', 'register_setting',
            'host_function', 'cd_level', 'hw_dvfs', 'sd-vmch-fastoff'}
CONFIG = {'MMC': 'y', 'MMC_BLOCK': 'y', 'MMC_BLOCK_MINORS': '32', 'MMC_MTK': 'y', 'MMC_CQHCI': 'y', 'EXFAT_FS': 'y',
          'EXFAT_DEFAULT_IOCHARSET': '"utf8"', 'FAT_FS': 'y', 'VFAT_FS': 'y', 'FAT_DEFAULT_CODEPAGE': '437', 'NLS': 'y',
          'NLS_CODEPAGE_437': 'y', 'NLS_ISO8859_1': 'y', 'NLS_UTF8': 'y'}


def load_parser():
    spec = importlib.util.spec_from_file_location('inspect_fdt', ROOT / 'tools/inspect-fdt.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def enabled(nodes, path):
    while True:
        v = nodes[path].get('status')
        if v and v['strings'][0] not in ('okay', 'ok'):
            return False
        if path == '/':
            return True
        path = path.rpartition('/')[0] or '/'


def cells(node, prop):
    return node[prop]['cells']


def check_pins(nodes, path, handle):
    assert cells(nodes[path], 'phandle') == [handle] and enabled(nodes, path), path
    kids = sorted(p for p in nodes if p.startswith(path + '/'))
    assert kids == sorted(path + '/' + k for k in ['pins_cmd_dat', 'pins_clk']), kids
    for name, mux, pull, other in [('pins_cmd_dat', CMD_DAT, 'bias-pull-up', 'bias-pull-down'),
                                   ('pins_clk', CLK, 'bias-pull-down', 'bias-pull-up')]:
        n = nodes[path + '/' + name]
        assert cells(n, 'pinmux') == mux and cells(n, 'drive-strength') == [3] and cells(n, pull) == [R1R0_10], (path, name)
        assert 'input-enable' in n and 'input-schmitt-enable' in n and other not in n, (path, name)


def check_board(fdt, board):
    dts = subprocess.run([str(DTC), '-q', '-I', 'dtb', '-O', 'dts', str(board)], capture_output=True, text=True, check=True).stdout
    assert re.search(r'\tmsdc@11240000 \{', dts) and 'mediatek,mt8183-mmc' in dts
    nodes = fdt.decode(board.read_bytes())['nodes']
    by = {cells(n, 'phandle')[0]: p for p, n in nodes.items() if 'phandle' in n}
    for name, h in PHANDLES.items():
        assert h in by and enabled(nodes, by[h]), (name, h)
    assert by[PHANDLES['pio']] == PIO and by[PHANDLES['topckgen']] == '/topckgen@10000000' and by[PHANDLES['infracfg_ao']] == '/infracfg_ao@10001000'
    assert nodes[by[PHANDLES['vmch']]]['regulator-name']['strings'] == ['vmch']
    vmc = nodes[by[PHANDLES['vmc']]]
    assert vmc['regulator-name']['strings'] == ['vmc']
    assert cells(vmc, 'regulator-min-microvolt') == cells(vmc, 'regulator-max-microvolt') == [3000000]

    p = nodes[PIO]
    names = p['reg-names']['strings']
    reg = cells(p, 'reg')
    i = names.index('iocfg1')
    assert reg[4 * i:4 * i + 4] == [0, 0x11e80000, 0, 0x1000]

    m = nodes[MSDC]
    assert enabled(nodes, MSDC)
    assert m['compatible']['strings'] == ['mediatek,mt6771-mmc', 'mediatek,mt8183-mmc']
    assert cells(m, 'reg') == [0, 0x11240000, 0, 0x1000, 0, 0x11e10000, 0, 0x1000]
    assert cells(m, 'interrupts') == [0, 78, 8] and 'interrupt-parent' not in m
    t, f = PHANDLES['topckgen'], PHANDLES['infracfg_ao']
    assert cells(m, 'clocks') == [t, CLOCK_IDS['TOP_MUX_MSDC30_1'], f, CLOCK_IDS['INFRACFG_AO_MSDC1_CG'], f, CLOCK_IDS['INFRACFG_AO_MSDC1_SCK_CG']]
    assert m['clock-names']['strings'] == ['source', 'hclk', 'source_cg']
    assert cells(m, 'assigned-clocks') == [t, CLOCK_IDS['TOP_MUX_MSDC30_1']]
    assert cells(m, 'assigned-clock-parents') == [t, CLOCK_IDS['TOP_MSDCPLL_D2']] and 'assigned-clock-rates' not in m
    assert m['pinctrl-names']['strings'] == ['default', 'state_uhs']
    assert cells(m, 'vmmc-supply') == [PHANDLES['vmch']] and cells(m, 'vqmmc-supply') == [PHANDLES['vmc']]
    assert 'cd-gpios' not in m and 'cd-debounce-delay-ms' not in m and 'cd-inverted' not in m
    assert cells(m, 'bus-width') == [4] and cells(m, 'max-frequency') == [50000000]
    for flag in ('cap-sd-highspeed', 'no-mmc', 'no-sdio', 'disable-wp', 'broken-cd'):
        assert m[flag]['hex'] == '', flag
    modes = [k for k in m if k.startswith(('sd-uhs-', 'mmc-')) or k in ('cap-mmc-highspeed', 'non-removable')]
    assert not modes, modes
    assert not MTK_ONLY & set(m), MTK_ONLY & set(m)
    assert not [q for q in nodes if q.startswith(MSDC + '/')]
    check_pins(nodes, by[cells(m, 'pinctrl-0')[0]], cells(m, 'pinctrl-0')[0])
    check_pins(nodes, by[cells(m, 'pinctrl-1')[0]], cells(m, 'pinctrl-1')[0])
    assert not any(0x300 in n.get('pinmux', {}).get('cells', []) for q, n in nodes.items() if q.startswith(PIO + '/msdc1_'))
    assert by[cells(m, 'pinctrl-0')[0]].startswith(PIO + '/') and by[cells(m, 'pinctrl-1')[0]].startswith(PIO + '/')

    assert nodes['/aliases']['mmc1']['strings'] == [MSDC]
    assert not any(v.get('strings', [''])[0].startswith(MSDC + '/') for v in nodes['/__symbols__'].values())
    assert not enabled(nodes, '/msdc1_top@11e10000') and not enabled(nodes, '/msdc1_ins')
    hosts = [q for q, n in nodes.items() if enabled(nodes, q) and set(n.get('compatible', {}).get('strings', [])) &
             {'mediatek,msdc', 'mediatek,mt8183-mmc', 'mediatek,mt6771-mmc'}]
    assert hosts == [MSDC], hosts
    return {'board': str(board), 'sha256': hashlib.sha256(board.read_bytes()).hexdigest(),
            'pinctrl': {'default': by[cells(m, 'pinctrl-0')[0]], 'state_uhs': by[cells(m, 'pinctrl-1')[0]]}}


def main():
    fdt = load_parser()
    header = (U / 'include/dt-bindings/clock/mt6771-clk.h').read_text()
    for name, v in CLOCK_IDS.items():
        assert re.search(r'#define %s\s+%d\b' % (name, v), header), name
    boards = [check_board(fdt, b) for b in BOARDS]

    config = {}
    for line in (BUILD / '.config').read_text().splitlines():
        mm = re.match(r'^CONFIG_([A-Za-z0-9_]+)=(.*)$', line)
        if mm:
            config[mm.group(1)] = mm.group(2)
    wrong = {k: config.get(k) for k, v in CONFIG.items() if config.get(k) != v}
    assert not wrong, wrong
    assert 'MMC_CRYPTO' not in config
    src = (U / 'drivers/mmc/host/mtk-sd.c').read_text()
    for s in ('"mediatek,mt8183-mmc"', '"source_cg"', '"hclk"', '"state_uhs"'):
        assert s in src, s
    assert (BUILD / 'drivers/mmc/host/mtk-sd.o').exists()
    matches = []
    for f in (U / 'drivers').rglob('*.c'):
        text = f.read_text(errors='replace')
        if ('"mediatek,mt8183-mmc"' in text or '"mediatek,mt6771-mmc"' in text) and (BUILD / f.relative_to(U).with_suffix('.o')).exists():
            matches.append(str(f.relative_to(U)))
    assert matches == ['drivers/mmc/host/mtk-sd.c'], matches

    record = {'boards': boards, 'config': CONFIG, 'config_path': str(BUILD / '.config'), 'clock_ids': CLOCK_IDS,
              'compatible_owners': matches, 'checker_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'scope': 'Offline DT and config check, high speed only, card detect polled; probing and tuning are untested'}
    RECORD.write_text(json.dumps(record, indent=2) + '\n')
    print(f'{MSDC} okay for mtk-sd on {len(boards)} boards, high speed 50 MHz, vmch/vmc, CD polled; '
          f'{len(CONFIG)} config options set; mtk-sd the only built match')


if __name__ == '__main__':
    main()
