# Mwongozo Rahisi wa NIDA Photo API

Mwongozo huu umeandikwa kwa lugha rahisi ili uweze kuunganisha mfumo wako (au mifumo mingi) ndani ya dakika 2 bila kikwazo cha IP.

---

## 1. Unachohitaji (Vitu 2 Tu)

1. **Anwani (URL):** `https://APP-URL`
2. **Funguo ya API (`X-API-Key`):** Umepewa na msimamizi (mfano `nida_live_...`).
   > Funguo hii inaweza kutumika kwenye mfumo mmoja au mifumo yako mingi, ikiwa na kikomo cha maombi ya siku nzima kinachorejea upya kila siku saa 6:00 usiku (EAT).

---

## 2. Angalia Hali & Kikomo Chako cha Leo (`GET /api/v1/ping` au `GET /api/v1/quota`)

Maombi haya hayapunguzi kikomo chako cha siku:

```bash
curl https://APP-URL/api/v1/ping \
  -H "X-API-Key: FUNGUO_YAKO"
```

---

## 3. Vuta Picha ya NIDA (`POST /api/v1/nida-photo`)

Unaweza kupata picha kwa **JSON** (kawaida) au **PNG moja kwa moja** (`?format=png`).

### A. JavaScript / Node.js

```javascript
const res = await fetch("https://APP-URL/api/v1/nida-photo", {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    "X-API-Key": "FUNGUO_YAKO",
  },
  body: JSON.stringify({ nida: "19900101123450000112" }),
});

const data = await res.json();
if (data.ok) {
  // base64Png -> weka moja kwa moja kwenye <img src={data.photo.base64Png} />
  // rawBase64 -> hifadhi kama faili la PNG: Buffer.from(data.photo.rawBase64, "base64")
  console.log("Picha tayari:", data.photo.filename, "Imebaki leo:", data.quota.dailyRemaining);
} else {
  console.log("Tatizo:", data.error);
}
```

### B. PHP (Laravel / PHP ya Kawaida)

```php
<?php
$ch = curl_init("https://APP-URL/api/v1/nida-photo");
curl_setopt_array($ch, [
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_POST => true,
    CURLOPT_TIMEOUT => 180,
    CURLOPT_HTTPHEADER => [
        "Content-Type: application/json",
        "X-API-Key: FUNGUO_YAKO",
    ],
    CURLOPT_POSTFIELDS => json_encode(["nida" => "19900101123450000112"]),
]);

$response = curl_exec($ch);
$data = json_decode($response, true);

if (!empty($data["ok"])) {
    file_put_contents("picha_nida.png", base64_decode($data["photo"]["rawBase64"]));
}
```

### C. Python

```python
import base64
import requests

res = requests.post(
    "https://APP-URL/api/v1/nida-photo",
    headers={"X-API-Key": "FUNGUO_YAKO"},
    json={"nida": "19900101123450000112"},
    timeout=180,
)
data = res.json()

if data.get("ok"):
    with open("picha_nida.png", "wb") as f:
        f.write(base64.b64decode(data["photo"]["rawBase64"]))
```

### D. Njia Fupi ya Kupata Picha ya PNG Moja kwa Moja (`GET`)

```bash
curl "https://APP-URL/api/v1/nida-photo/19900101123450000112?format=png" \
  -H "X-API-Key: FUNGUO_YAKO" \
  --output picha.png
```

---

## 4. Majibu ya API

### Mafanikio (`200 OK`)

```json
{
  "ok": true,
  "nida": "19900101123450000112",
  "cached": false,
  "durationMs": 2350,
  "quota": {
    "dailyLimit": 100,
    "dailyUsed": 1,
    "dailyRemaining": 99,
    "resetsDate": "2026-12-04"
  },
  "photo": {
    "filename": "nida_profile_123450000112.png",
    "mimeType": "image/png",
    "width": 120,
    "height": 120,
    "base64Png": "data:image/png;base64,iVBORw0KGgo...",
    "rawBase64": "iVBORw0KGgo..."
  }
}
```

### Misimbo ya Hitilafu

| HTTP | `code` | Maana |
| --- | --- | --- |
| `400` | `INVALID_NIDA_FORMAT` | Namba ya NIDA haipo au si sahihi |
| `401` | `INVALID_API_KEY` | Funguo ya API haipo au si sahihi |
| `403` | `API_KEY_DISABLED` | Funguo imesitishwa na msimamizi |
| `422` | `PHOTO_NOT_FOUND` | Namba ya NIDA haina picha kwenye portal |
| `429` | `DAILY_LIMIT_REACHED` | Kikomo chako cha maombi ya siku kimefikiwa (kitarejea kesho) |

---

## 5. Sheria za Msingi

- **Weka funguo kwenye seva (Backend) pekee** — usiiweke `X-API-Key` ndani ya HTML au JavaScript ya browser.
- **Weka `timeout` ya sekunde 180** kwenye HTTP client yako.
