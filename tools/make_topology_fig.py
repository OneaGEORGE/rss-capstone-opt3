#!/usr/bin/env python3
"""report/figures/topology.png from notes/course_facts.md + src/topology_auth.py (att added).
graphviz dot is missing on this VM (evidence/env/versions.txt), so matplotlib is used."""
import os
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AP = ('ap1', 50, 50, 'AP ap1 (OVSAP, dpid 1)\nSSID sdwn-lab, ch 1, mode g\nclient isolation, failMode=secure')
STAS = [('sta1', 40, 50, '10.0.0.1', 'sensor-A sender'),
        ('sta2', 60, 50, '10.0.0.2', 'gateway UDP :56830\n(TLS :8443 in S2)'),
        ('sta3', 50, 60, '10.0.0.3', 'sensor-B sender'),
        ('att', None, None, '10.0.0.4', 'attacker (added)')]


def main():
    import re
    src = open(os.path.join(ROOT, 'src', 'topology_auth.py')).read()
    m = re.search(r"addStation\('att'.*?position='([\d.]+),([\d.]+)", src, re.S)
    ax_, ay_ = (float(m.group(1)), float(m.group(2))) if m else (50, 40)
    fig, ax = plt.subplots(figsize=(7.2, 5.2))
    ax.add_patch(plt.Circle((50, 50), 14, color='tab:blue', alpha=0.06))
    ax.plot(50, 50, marker='^', ms=16, color='tab:blue')
    ax.annotate(AP[3], (50, 50), xytext=(52, 48.5), ha='left', va='top', fontsize=8)
    for name, x, y, ip, role in STAS:
        if x is None:
            x, y = ax_, ay_
        col = 'tab:red' if name == 'att' else ('tab:green' if name == 'sta2' else 'tab:gray')
        ax.plot([50, x], [50, y], ls=':', color='gray', lw=1)
        ax.plot(x, y, 'o', ms=12, color=col)
        below = name == 'att'
        ax.annotate(f'{name} {ip}\n{role}\npos ({x:g},{y:g})', (x, y), xytext=(x, y - 1.6 if below else y + 1.6),
                    ha='center', va='top' if below else 'bottom', fontsize=8)
    ax.text(28, 66.5, 'POX controller sdwn_learning\n127.0.0.1:6633 (OpenFlow 1.0) -> ap1',
            fontsize=8, bbox=dict(fc='#f3f3f3', ec='gray'))
    ax.text(27, 31, 'wmediumd (interference), logDistance exp=3.0\nall stations share the VM clock',
            fontsize=8, color='dimgray')
    ax.set_xlim(26, 74)
    ax.set_ylim(30, 70)
    ax.set_aspect('equal')
    ax.set_xlabel('x (m)')
    ax.set_ylabel('y (m)')
    ax.set_title('Mininet-WiFi topology (src/topology_auth.py, copy of /opt/sdwn-lab/topology.py)', fontsize=9)
    out = os.path.join(ROOT, 'report', 'figures', 'topology.png')
    fig.tight_layout()
    fig.savefig(out, dpi=150)
    print('wrote', out, 'att pos', ax_, ay_)


if __name__ == '__main__':
    main()
