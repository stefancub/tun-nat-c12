# tunnat — router NAT și firewall cu stare, în user-space, pe interfețe TUN

Proiect C12, *Rețele de calculatoare* 2026–2027: **NAT Router and Firewall with Netfilter-Style Rules**.

`tunnat` este un gateway NAT scris în C care rulează în întregime în spațiul utilizator. Primește
pachetele IP brute de pe două interfețe TUN (LAN și WAN), le urmărește într-o tabelă de conexiuni,
aplică reguli de firewall cu stare (în stilul netfilter/iptables), face translatarea adreselor și
porturilor (SNAT/masquerade și port forwarding/DNAT) pentru TCP, UDP și ICMP și le trimite pe
cealaltă interfață. Conține și un ALG pentru FTP, care rezolvă problema clasică a modului activ în
spatele NAT.

```
[ tnat-lan ]  192.168.1.10/24 ──tun-lan──▶ ( tunnat ) ──tun-wan──▶ 203.0.113.2/24  [ tnat-wan ]
              default route via tun-lan    lan 192.168.1.1          „Internetul”
                                           wan 203.0.113.1
```

## Ce face

| Funcție | Detalii |
| --- | --- |
| NAT sursă (masquerade) | TCP, UDP și ICMP echo; păstrează portul clientului dacă e liber, altfel alocă din `port_range` |
| Port forwarding (DNAT) | `forward tcp 8080 192.168.1.10:80`; adresa clientului extern se păstrează |
| Connection tracking | tabelă hash indexată pe ambele direcții; mașină de stări TCP (SYN_SENT … TIME_WAIT); timeout-uri per stare |
| Firewall cu stare | lanțuri `input` și `forward`, politici implicite, reguli `accept`/`drop`/`reject` cu potrivire pe interfață, protocol, adrese (cu negare), liste și intervale de porturi și stare (`new`, `established`, `related`, `invalid`); contoare de potriviri |
| ICMP | erori ICMP (port unreachable, time exceeded) translatate împreună cu pachetul inclus în ele (RELATED); gateway-ul răspunde la ping, trimite *time exceeded* la TTL 1 și *admin prohibited* la `reject` |
| ALG FTP | rescrie `PORT`/`EPRT` (client în LAN, mod activ) și `227` (server în LAN, mod pasiv); deschide o *expectation* pentru conexiunea de date; ajustează numerele de secvență TCP când lungimea se schimbă |
| Vizualizare și control | `natctl conntrack \| expect \| stats \| rules \| flush \| reload`, mod `-w` (watch); `SIGHUP` reîncarcă regulile, `SIGUSR1` scrie tabela în log |
| Logging | nivele `error`/`warn`/`info`/`debug`, fișier opțional, cuvântul `log` pe o regulă scrie pachetele potrivite |

## Compilare și rulare

```sh
make                 # tunnat, natctl, netcfg
make test            # teste unitare (fără drepturi de root)
sudo make integration    # 28 de teste cu trafic real prin gateway, în network namespaces
sudo scripts/bench.sh    # măsurători de performanță -> results/*.csv
sudo scripts/compare.sh  # tunnat vs NAT-ul din kernel (iptables) -> results/compare*.{csv,txt}
sudo scripts/capture.sh  # capturi pcapng pe ambele laturi, 6 scenarii -> captures/
sudo scripts/demo.sh     # demonstrația ghidată pentru susținere (Enter între pași)
```

Cerințe: Linux cu `/dev/net/tun`, gcc, make, Python 3 și curl (pentru teste). `iproute2` este
folosit dacă există; altfel scripturile folosesc utilitarul inclus `netcfg`.

Testbed manual:

```sh
sudo scripts/testbed.sh up conf/testbed.conf
sudo scripts/testbed.sh lan curl http://203.0.113.2/        # trafic din LAN
sudo ./natctl conntrack                                      # tabela de conexiuni
sudo ./natctl -w 1 stats                                     # statistici, actualizate la 1 s
sudo scripts/testbed.sh down
```

Pe un sistem real, cu interfețe create în namespace-ul curent, se omit `lan_netns`/`wan_netns` și
se configurează adresele și rutele host-urilor ca la orice TUN.

## Configurare

Vezi `conf/testbed.conf` (comentat). Esențial:

```
lan_ip 192.168.1.1        lan_net 192.168.1.0/24        wan_ip 203.0.113.1
policy forward drop
rule forward accept state established,related
rule forward reject in lan proto tcp dport 25 log
rule forward accept in lan
rule forward accept in wan proto tcp dst 192.168.1.10 dport 80   # vede destinația de după DNAT
forward tcp 8080 192.168.1.10:80
```

Regulile se evaluează de sus în jos și decide prima potrivire. Lanțul `forward` vede pachetul
**după DNAT și înainte de SNAT**, ca `FORWARD` din netfilter.

## Arhitectură

| Fișier | Rol |
| --- | --- |
| `src/pkt.c` | parsare IPv4/TCP/UDP/ICMP, sume de control (RFC 1071, actualizare incrementală RFC 1624), rescrierea antetelor |
| `src/ct.c` | tabela de conexiuni, alocarea porturilor publice, mașina de stări TCP, timeout-uri, *expectations*, ajustarea secvențelor |
| `src/config.c` | parserul fișierului de configurare și motorul de reguli |
| `src/ftp.c` | parsarea și formatarea `PORT`/`EPRT`/`227`, rescrierea payload-ului |
| `src/gw.c` | calea unui pachet: lookup → firewall → NAT → ALG → ICMP; independentă de TUN, deci testabilă unitar |
| `src/tun.c`, `src/main.c` | crearea TUN (și în alt namespace), bucla `poll`, socket-ul de control, semnale |
| `tools/natctl.c` | vizualizatorul tabelei de conexiuni și clientul de control |

Ideea centrală, preluată din netfilter: fiecare conexiune are un tuplu **original** și un tuplu
**reply** (cum vor arăta răspunsurile după NAT), ambele indexate în aceeași tabelă hash. Un pachet
își găsește conexiunea și direcția dintr-un singur lookup. Translatarea e uniformă: pachetul din
direcția *d* este rescris încât să arate ca inversul tuplului direcției opuse.

## FTP și NAT (modul activ)

În modul activ, clientul îi trimite serverului `PORT 192,168,1,10,p1,p2`, adică adresa lui privată.
Serverul încearcă să se conecteze la ea și eșuează: `425 Can't open data connection`. Testul de
integrare arată exact asta cu `ftp_alg off`. Cu ALG-ul pornit, gateway-ul:

1. rescrie comanda în `PORT 203,0,113,1,P1,P2` cu un port public P rezervat;
2. creează o *expectation*: o conexiune TCP de la serverul FTP spre `203.0.113.1:P` va fi admisă ca
   RELATED și translatată spre `192.168.1.10:port`;
3. ține evidența diferenței de lungime (de exemplu `192,168,1,10` → `203,0,113,1` înseamnă −1 octet)
   și corectează `seq`/`ack` pe tot restul conexiunii de control. Altfel cele două capete s-ar
   desincroniza.

## Rezultate (testbed cu namespaces, `scripts/bench.sh`)

| Măsurătoare | Valoare |
| --- | --- |
| Throughput TCP (HTTP, 200 MB, 5 rulări) | 214–286 MB/s |
| RTT ICMP: gateway / prin NAT | 0,312 ms / 0,348 ms (media a 200 de probe) |
| Conexiuni noi pe secundă (fiecare = intrare nouă în conntrack) | 11 000 – 17 000 (fără gateway: ~29 000) |
| Lookup conntrack, 100 → 200 000 conexiuni | 11 → 241 ns |

Valorile depind de mașină. Datele brute sunt în `results/`.

## Limitări cunoscute

- doar IPv4; fragmentele IP sunt aruncate (contorizate în `stats`);
- un singur IP public; nu există hairpin NAT (LAN → `wan_ip:port_forwardat`);
- ALG-ul tratează comanda `PORT`/`EPRT`/`227` doar la începutul unui segment (cazul normal); nu
  corectează blocurile SACK după redimensionare; `EPSV`/`229` nu au nevoie de rescriere de adresă,
  dar nici nu primesc *expectation*;
- urmărirea TCP nu validează ferestrele de secvență (spre deosebire de `nf_conntrack_tcp`);
- un singur fir de execuție.
