# yuwaf

Nginx / Apache erişim loglarında web saldırılarını bulur: SQL injection, XSS, dizin gezme, LFI, komut çalıştırma, Log4Shell, SSRF, hassas dosya avı ve tarama araçları. Saldırgan IP'leri skorla sıralar; saldırının **2xx yanıt alıp almadığını** ayrıca işaretler.

Engellemez, yalnızca kayıtları okur (WAF'ın tespit kısmı). Python 3.10+ standart kütüphanesi; bağımlılık yok.

## Nasıl çalışır

1. Her satır "combined" log biçimiyle ayrıştırılır (IP, zaman, istek, durum kodu, referer, user-agent).
2. Yol ve referer üç kata kadar URL çözülür (`%252e%252e` → `..`), küçük harfe çevrilir.
3. `signatures.py` içindeki imzalar yol, referer ve user-agent üzerinde aranır.
4. IP başına toplanır. Skor: kategori önemleri + tarama aracı (+15) + 20'den fazla 404 (+10) + tehlikeli bir saldırı 2xx aldıysa (+25).

`&id=5`, `siyah and beyaz` gibi normal istekler eşleşmesin diye imzalar sınırlı tutulmuştur; testlerde bunlar da denenir.

## Kullanım

```bash
python -m yuwaf samples/access.log            # skoru 20+ olan IP'ler
python -m yuwaf /var/log/nginx/access.log --min 1 --hits
python -m yuwaf access.log --json
```

Örnek çıktı:

```
35 istek, 17 saldiri eslesmesi, 6 IP
 85  185.220.101.5        2 istek  lfi:2, traversal:1, rce:1
     2xx ile basarili olabilir=1
 60  45.9.12.8            3 istek  sqli:3
     arac=sqlmap  2xx ile basarili olabilir=3
```

## Test

```bash
pip install pytest
python -m pytest
```

## Yapı

```
yuwaf/
  signatures.py   saldırı imzaları ve tarama aracı listesi
  analyze.py      log ayrıştırma, URL çözme, IP bazlı skor
  cli.py          komut satırı
samples/          normal trafik + saldırı örnekleri içeren log
tests/            pytest
```

## Sınırlar

POST gövdesi loglarda olmadığı için gövdedeki saldırıları göremez. "2xx ile başarılı olabilir" bir ipucudur: sunucu hatayı 200 ile dönüyorsa yanlış alarm verir. İmzalar regex tabanlıdır; gizlemeye uğraşan bir saldırgan atlatabilir.

## Lisans

MIT
