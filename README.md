# yuwaf

Nginx veya Apache erişim loglarında web saldırılarını bulur ve saldırgan IP'leri puana göre sıralar.

## Özellikler

- SQL injection, XSS, dizin gezme, LFI, komut çalıştırma, Log4Shell, SSRF
- `.env`, `.git` gibi hassas dosya taramaları
- sqlmap, nikto gibi tarama araçlarını tanır
- URL kodlamasını çözer (`%252e%252e` → `..`)
- Saldırı 200 yanıtı aldıysa "başarılı olabilir" diye işaretler

## Kurulum

Python 3.10 veya üstü gerekir. Harici paket kullanmaz.

```bash
git clone https://github.com/yusft/yuwaf.git
cd yuwaf
```

## Kullanım

```bash
python -m yuwaf samples/access.log
python -m yuwaf /var/log/nginx/access.log --min 1 --hits
python -m yuwaf access.log --json
```

Örnek çıktı:

```
 85  185.220.101.5        2 istek  lfi:2, traversal:1, rce:1
     2xx ile basarili olabilir=1
 60  45.9.12.8            3 istek  sqli:3
     arac=sqlmap
```

Sadece logu okur, hiçbir şeyi engellemez.

## Test

```bash
pip install pytest
python -m pytest
```

## Sorumluluk Reddi

Bu araç eğitim ve savunma amaçlı geliştirilmiştir. Yalnızca sahibi olduğun ya da test etmek için açık izin aldığın sistemlerde kullan. Aracın kullanımından doğan tüm sorumluluk kullanıcıya aittir; geliştirici, yanlış kullanım veya ortaya çıkabilecek herhangi bir zarardan sorumlu tutulamaz.

## Lisans

MIT
