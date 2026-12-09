# 🎁 Wichtel-Auslosung (GitHub Pages)

Eine statische, verschlüsselte Wichtel-Web-App für GitHub Pages — ohne Server und ohne dass der Organisator vorab sieht, wer wen gezogen hat.

## Teilnehmer & Regeln
- Erlaubte Namen: **Tobi, Laurenz, Jan, Jörn, Jana, Jordi, Joline, Emil, Mathis**
- Jede Person wird garantiert genau **1×** gezogen und zieht nicht sich selbst.
- **Emil** und **Joline** können sich gegenseitig nicht ziehen.
- Jeder erhält eine persönliche 4-stellige PIN (`AES-GCM-256` + `PBKDF2`), sodass niemand als fremde Person einloggen oder andere Paare im Quellcode auslesen kann.

## Schritt-für-Schritt für GitHub Pages
1. Neues Repository auf GitHub anlegen und diesen Ordner hochladen (`index.html`, `setup.html`, `wichtel-core.js`, `draw-data.js`).
2. Im GitHub-Repository unter **Settings → Pages** bei *Source* **Deploy from a branch** (`main` / `(root)`) aktivieren.
3. Deine gehostete Setup-Seite öffnen: `https://<dein-name>.github.io/<repo-name>/setup.html`
4. Auf **„Neue verschlüsselte Auslosung erzeugen“** klicken.
5. `draw-data.js` herunterladen und die bestehende `draw-data.js` im Repository ersetzen (committen & pushen).
6. Jedem der 9 Teilnehmer über **„Text kopieren“** privat seinen persönlichen Code schicken (z. B. per WhatsApp).
7. Den Link zu `https://<dein-name>.github.io/<repo-name>/` teilen – fertig!
