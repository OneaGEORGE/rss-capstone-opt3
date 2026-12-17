# Scenariu video demo (≈10 min): RSS Capstone Opțiunea 3, telemetrie IoT autentificată

Prezintă: Onea George. Se bazează pe `demo/demo.sh` și `demo/DEMO_SCRIPT.md` (Faza 5).
Cerința din TASK.md: o comandă (`bash demo/demo.sh`, ≈6 min), plan de 10 minute minut cu minut, împărțit A/B,
care acoperă rularea live și rezultatele. Regula de aur: **spuneți doar numere care se văd pe ecran.**

---

## Partea 0. Tutorial: cum deschizi totul (înainte de înregistrare, ≈10 min, nu se filmează)

1. **Pornește VM-ul.** În VirtualBox, selectează VM-ul (Ubuntu 22.04, user `osboxes`) și apasă *Start*
   (sau *Resume* dacă e pe pauză). Așteaptă desktopul.
2. **Deschide un terminal:** `Ctrl+Alt+T`. Fă-l pe tot ecranul (dublu-clic pe bara de titlu).
3. **Mărește fontul** ca să se citească în video: `Ctrl+Shift+=` de 3-4 ori (sau `Ctrl` + rotița mouse-ului).
4. **Intră în folderul proiectului:**
   ```bash
   cd ~/capstone
   ```
5. **Verificări rapide** (fiecare durează o secundă):
   ```bash
   ls keys                 # trebuie să apară sensor-A.key, sensor-B.key, gateway_keys.json
   sudo true               # cere parola o dată; după asta sudo nu mai întreabă câteva minute
   sudo mn -c >/dev/null 2>&1   # curăță orice rest de Mininet de la rulări vechi
   clear
   ```
   Dacă `keys` e gol: `python3 tools/gen_keys.py` (o singură dată).
   **Nu porni POX de mână.** Scriptul demo îl pornește singur (și îl oprește la final).
6. **Pregătește figura de topologie** într-o a doua fereastră (pentru minutul 0):
   ```bash
   xdg-open report/figures/topology.png
   ```
   și raportul PDF (pentru minutul 8:45): `xdg-open RSS_Capstone_Opt3_Onea_Report.pdf`
7. **Pornește înregistrarea ecranului.** Recomandat: **OBS Studio pe calculatorul gazdă** (Windows/Mac),
   cu sursă *Window Capture* pe fereastra VirtualBox și microfonul activat. Așa VM-ul nu se încarcă în plus
   și se înregistrează și vocea. Alternativă în VM: tasta `Print Screen` → butonul cu cameră video
   (înregistrare ecran GNOME). Atenție: GNOME **nu înregistrează sunet**, deci vocea ar trebui înregistrată separat.
8. Repetă o dată fără înregistrare (`bash demo/demo.sh`), ca să știi ritmul. La final rulează din nou `sudo mn -c`.

---

## Partea 1. Scenariul propriu-zis

Comanda unică: `bash demo/demo.sh`. Fiecare etapă se oprește cu `[Enter] to continue`; apăsați Enter
**doar după ce ați terminat de vorbit** pe etapa respectivă. Asta vă controlează timpii.

### 0:00 - 1:00 · Introducere (pe ecran: figura topology.png)
**Ce faci:** arăți fereastra cu `topology.png`.
**Ce spui:**
> „Bună ziua, sunt Onea George, Opțiunea 3: telemetrie IoT autentificată. Pornim de la
> scenariul 4 din Sesiunea 3: senzorii trimit JSON prin UDP la gateway-ul 10.0.0.2. Problema: gateway-ul
> crede orice câmp „device”. Avem patru stații pe același SSID deschis: sta1 este sensor-A, sta3 este
> sensor-B, sta2 este gateway-ul, iar att, cu 10.0.0.4, este atacatorul adăugat de noi.”

**Ce se întâmplă:** doar prezentare, nu rulează nimic.

### 1:00 - 2:00 · Etapa 1/7: problema și soluția
**Ce faci:** treci în terminal, tastezi `bash demo/demo.sh` și Enter. Apare bannerul „1/7”.
**Ce spui:**
> „Soluția noastră: fiecare dispozitiv are cheia lui. Senzorul calculează un HMAC-SHA256 peste un șir
> canonic: device, epoch, seq, timestamp și citirea. Gateway-ul compară tag-ul cu compare_digest, în timp
> constant, apoi verifică prospețimea, o fereastră de 30 de secunde, și replay-ul, per dispozitiv, pe perechea
> epoch și seq. Tag-ul se verifică primul, deci un mesaj fals nu poate modifica starea gateway-ului.”

**Ce se întâmplă:** scriptul doar afișează text. Apasă Enter la final.

### 2:00 - 2:45 · Etapa 2/7: teste offline
**Ce faci:** după Enter rulează testele unitare (câteva secunde).
**Ce spui:**
> „Înainte de rețea, testele unitare: acoperă fiecare vector de atac, dispozitiv necunoscut, impersonare,
> ambele cazuri de repornire, limita ferestrei de timp și persistența stării gateway-ului.”
> (citește de pe ecran linia `Ran … tests` și `OK`).

**Ce se întâmplă:** rulează `tests/test_offline.py`, fără Mininet. Se vede ultima parte a rezultatului.

### 2:45 - 4:30 · Etapa 3/7: rularea LIVE în Mininet-WiFi (≈1-2 min)
**Ce faci:** Enter. Dacă cere parola sudo, o tastezi. Apoi doar privești și comentezi.
**Ce spui:**
> „Acum pornește totul live: controllerul POX, punctul de acces și cele patru stații în Mininet-WiFi.
> Prima linie care apare: gateway-ul ORIGINAL al cursului acceptă un mesaj „sensor-A” trimis de fapt de
> atacator, de la 10.0.0.4. Apoi rulează gateway-ul nostru autentificat: fiecare linie REJECT apare în timp
> real, cu motivul respingerii, în timp ce cei doi senzori reali trimit câte 50 de citiri.”

**Ce se întâmplă pe ecran:** scriptul pornește `src/run_scenario.py` (care pornește POX singur, apoi topologia)
și urmărește două loguri. Apare `ORIGINAL GATEWAY ACCEPTED device=sensor-A from 10.0.0.4 ...`, apoi linii
`REJECT bad_tag ...`, `REJECT missing_tag ...`, `REJECT replay_or_old_seq ...` etc. La final: `run finished (exit 0)`
și calea folderului de dovezi `evidence/runs/<RUN_ID>_demo`. Rularea are limită de 180 s și curăță singură Mininet.
**Dacă pare că stă pe loc 10-20 s:** e normal, se pornesc POX și stațiile. Continuați să vorbiți.

### 4:30 - 5:15 · Etapa 4/7: „Înainte”
**Ce faci:** Enter.
**Ce spui:**
> „Înainte de soluția noastră: gateway-ul cursului a salvat citirea falsă ca venind de la sensor-A. Se vede
> src_ip 10.0.0.4, adică atacatorul, temperatura 99 și chiar un flag de anomalie. Deci un atacator poate
> declanșa alarme false în numele oricărui senzor.”

**Ce se întâmplă:** se afișează linia JSON din `original_accepts_spoof.txt`.

### 5:15 - 6:30 · Etapa 5/7: „După”, tabelul cu vectori
**Ce faci:** Enter. Arată cu mouse-ul fiecare rând.
**Ce spui:**
> „După: fiecare vector e respins cu motivul așteptat. Citire modificată, cheie greșită și sensor-A semnat cu
> cheia lui B dau toate bad_tag; gateway-ul nu le poate deosebi, și e intenționat. Apoi missing_tag, replay,
> unknown_device, mesaj vechi: stale_timestamp, și replay de dinainte de repornire: old_epoch. Toate PASS.
> Și în aceeași rulare, cei doi senzori legitimi: toate citirile acceptate.”
> (citește de pe ecran linia `sensor-A sent .. accepted ..; sensor-B sent .. accepted ..`).

**Ce se întâmplă:** se afișează tabelul generat de `tools/check_vectors.py` (expected vs observed, PASS/FAIL).

### 6:30 - 7:30 · Etapa 6/7: repornirea senzorului
**Ce faci:** Enter.
**Ce spui:**
> „Cazul (a): repornire naivă. Senzorul o ia de la seq 1 cu același epoch, deci gateway-ul respinge tot ca
> replay_or_old_seq. Cazul (b): senzorul salvează un „boot epoch” pe disc cu fsync și îl incrementează la
> fiecare pornire; mesajele sunt acceptate. Iar un mesaj capturat înainte de repornire și retrimis mai târziu
> e respins ca old_epoch.” (citește liniile `reboot (a)`, `reboot (b)` și `OVERALL: ALL PASS`).

**Ce se întâmplă:** se afișează liniile despre reboot din rezultatul rulării live.

### 7:30 - 8:45 · Etapa 7/7: costul și comparația cu TLS
**Ce faci:** Enter.
**Ce spui:**
> „Cât costă: din Faza 3, trei serii de câte 1000 de mesaje pe mod. Citim medianele: octeți pe mesaj,
> timpul de verificare, timpul total de procesare și latența, cu autentificare oprită și pornită.
> Linia TLS: TLS 1.3 cere un cadru de date plus un ACK per citire și un handshake. Concluzia: HMAC costă
> câțiva octeți pe mesaj; TLS costă handshake și ACK-uri, dar oferă și confidențialitate.”
> (citiți numerele exact cum apar pe ecran; sursele sunt scrise sub ele).

**Ce se întâmplă:** se citesc `evidence/overhead/overhead_table.csv` și `evidence/s2/tls_summary.csv`. Apare
bannerul „Done” cu folderul rulării.

### 8:45 - 9:30 · Limitări (pe ecran: PDF-ul, secțiunea 5)
**Ce faci:** treci la fereastra cu raportul PDF, la secțiunea 5.
**Ce spui:**
> „Limitări: nu avem confidențialitate, citirile se văd în clar; gateway-ul ține toate cheile; depindem de ceas;
> un atacator poate face DoS inundând cu tag-uri false; cheia stă în memoria flash a senzorului; și emularea
> nu este o rețea radio reală. Pentru 100 de senzori: chei aleatoare per dispozitiv sau derivate cu
> HKDF din cheia master și ID, cu key id pentru rotație și revocare.”

*Opțional (dacă aveți timp, extra-urile, care nu sunt în demo.sh):* într-un terminal
`cat evidence/extras/flood_summary.md` și spuneți ce scrie acolo despre inundarea cu tag-uri false.

### 9:30 - 10:00 · Încheiere
**Ce faci:** înapoi în terminal, pe bannerul „Done”.
**Ce spui:**
> „Dovezile acestei rulări live sunt în folderul afișat, iar toate dovezile sunt în arhiva ZIP.”
> „Vă mulțumesc, sunt deschis la întrebări.”

Oprește înregistrarea. Apoi, în terminal: `sudo mn -c >/dev/null 2>&1`.

---

## Dacă rularea live eșuează (plan B)
Nu opriți înregistrarea. Spuneți „rulăm din dovezile rulării anterioare” și arătați:
```bash
cat evidence/runs/20261216-112421_phase2/original_accepts_spoof.txt | tail -n 1
cat evidence/runs/20261216-112421_phase2/test_vectors_output.txt
```
Apoi vorbiți etapele 4-7 pe aceste fișiere (același text ca mai sus). Curățați cu `sudo mn -c` înainte de o nouă încercare.

## Sfaturi
- Vorbiți rar; dacă o etapă se termină mai repede, așteptați cu Enter până terminați fraza.
- Nu spuneți numere din memorie, doar ce e pe ecran.
- Nu deschide fișiere din `keys/` în video (sunt chei secrete).
