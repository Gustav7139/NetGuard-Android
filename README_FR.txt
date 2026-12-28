NETGUARD ANDROID v1.1.0 — Projet prêt à générer votre APK installable

OPTION 1 : GÉNÉRER L'APK EN 1 CLIC VIA GITHUB ACTIONS (SANS RIEN INSTALLER)
1. Créez un nouveau dépôt sur https://github.com (public ou privé).
2. Envoyez tous les fichiers de ce dossier dans le dépôt (y compris le dossier .github/workflows/).
3. Allez dans l'onglet "Actions" du dépôt -> "Build NetGuard Android APK" -> "Run workflow".
4. À la fin du build (~12-15 min), téléchargez l'artefact "NetGuard-Android-APK" en bas de page.
5. Transférez le fichier .apk sur votre téléphone Android et installez-le.

OPTION 2 : COMPILATION LOCALE (Linux ou Windows + WSL2 Ubuntu)
1. Installez les dépendances système :
   sudo apt update && sudo apt install -y git zip unzip openjdk-17-jdk python3-pip python3-venv autoconf libtool pkg-config zlib1g-dev libncurses5-dev libncursesw5-dev libtinfo5 cmake libffi-dev libssl-dev
2. Dans ce dossier :
   python3 -m venv .venv
   source .venv/bin/activate
   pip install --upgrade pip buildozer cython==0.29.36
   buildozer android debug
3. Récupérez l'APK prêt à installer dans le dossier bin/ (ex. netguard-1.1.0-arm64-v8a-debug.apk).

FONCTIONNALITÉS INCLUSES DANS CETTE VERSION
- Découverte rapide du réseau local Wi-Fi (CIDR jusqu'à /24) + détection SSDP UPnP.
- Identification des ports (caméras RTSP/ONVIF, interfaces web, SMB, RDP, IoT/MQTT, NAS, imprimantes).
- Inventaire persistant sur le téléphone (nom personnalisé, confiance, première/dernière détection).
- Fiche appareil détaillée avec conseils de sécurité par port ouvert et sauvegarde d'URL RTSP.
- Ouverture directe des flux RTSP dans votre lecteur vidéo Android (VLC, MX Player, etc.) ou du portail web dans le navigateur.
- Export JSON et CSV dans le stockage interne de l'application.
