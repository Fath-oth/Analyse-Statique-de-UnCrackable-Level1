# Rapport d'Audit — Analyse Statique de UnCrackable-Level1

---

## A) Informations Générales

| Champ             | Détail                                      |
|-------------------|---------------------------------------------|
| **Titre**         | Analyse statique de UnCrackable-Level1      |
| **Date**          | 23 avril 2026                               |
| **Analyste**      | FATH Othmane                 |
| **APK cible**     | `UnCrackable-Level1.apk`                    |
| **Origine**       | OWASP Mobile Security Testing Guide (MSTG) |
| **Outils utilisés** | JADX GUI, dex2jar, JD-GUI               |

---

## B) Résumé Exécutif

> **Niveau de risque global : 🔴 ÉLEVÉ**

L'analyse statique de `UnCrackable-Level1.apk` a permis d'identifier
**trois failles majeures** représentatives des vulnérabilités les plus
fréquentes dans les applications Android en production.

**Failles identifiées :**

1. **Secret codé en dur (*Hardcoded Secret*)** : Une clé AES et un secret
   chiffré sont directement intégrés dans le bytecode. Un attaquant
   disposant de l'APK peut reconstituer le secret en clair sans interagir
   avec un serveur.

2. **Détection de root contournable** : Les vérifications d'environnement
   compromis (binaire `su`, `test-keys`, debugger) reposent sur des
   contrôles applicatifs neutralisables par hooking (Frida) ou patching
   statique.

3. **Absence d'obfuscation** : Aucune protection contre l'ingénierie
   inverse. La décompilation via JADX GUI restitue un code quasi-original,
   rendant l'analyse triviale.

---

## C) Constats Détaillés

### Constat 1 — Hardcoded Secret (Clé AES et secret embarqués)

| Attribut    | Détail                                               |
|-------------|------------------------------------------------------|
| **Sévérité** | 🔴 Critique                                         |
| **Catégorie OWASP Mobile** | M9 – Insecure Data Storage / M10 – Insufficient Cryptography |

**Description :**

La logique de déchiffrement est entièrement résoluble par analyse statique.

- **Algorithme** : AES / Mode ECB / Padding PKCS7
- **Clé (hex)** : `8d127684cbc37c17616d806cf50473cc`
- **Secret chiffré (Base64)** : `5UJiFctbmgbDoLXmpL12mkno8HT4Lv8dlat8FxR2GOc=`
- **Secret déchiffré** : `I want to believe`

> Le mode **ECB** est lui-même une faiblesse cryptographique grave
> (absence d'IV, patterns déterministes).

**Localisation :**
Classe `sg.vantagepoint.a.a` — méthode de déchiffrement principale.

**Impact :**
Tout attaquant ayant accès à l'APK peut reconstituer le secret sans
exécuter l'application. En production : exposition de clés d'API, tokens
d'authentification ou données utilisateurs.

**Remédiation :**
- Ne jamais stocker de clés dans le code ou les ressources embarquées.
- Utiliser le **Android Keystore System** (stockage dans le TEE).
- Substituer le mode ECB par **AES/GCM** (authentifié, avec IV aléatoire).
- Envisager une dérivation de clé côté serveur pour les secrets critiques.

---

### Constat 2 — Détection de Root Inefficace et Contournable

| Attribut    | Détail              |
|-------------|---------------------|
| **Sévérité** | 🟠 Élevée          |
| **Catégorie OWASP Mobile** | M8 – Code Tampering |

**Description :**

L'application vérifie :
- Présence du binaire `su` dans les paths système.
- Présence de `test-keys` dans `android.os.Build.TAGS`.
- Debugger attaché via `android.os.Debug.isDebuggerConnected()`.

Ces contrôles sont contournables par :
- **Hooking dynamique** avec Frida (retour forcé à `false`).
- **Patching statique** (modification des opcodes Dalvik, recompilation).

**Localisation :**
Classe `sg.vantagepoint.uncrackable1.MainActivity` — méthode `onCreate()`
et `sg.vantagepoint.a.c`.

**Impact :**
Un attaquant sur un device rooté ou dans un émulateur peut contourner
l'ensemble des protections en quelques minutes.

**Remédiation :**
- Vérifications multi-couches en natif C/C++ via NDK.
- Solutions **RASP** (Runtime Application Self-Protection).
- Intégration de l'**API Google Play Integrity**.
- Contrôles d'intégrité du certificat de signature de l'APK.

---

### Constat 3 — Absence d'Obfuscation et Facilité d'Analyse Statique

| Attribut    | Détail                                              |
|-------------|-----------------------------------------------------|
| **Sévérité** | 🟡 Moyenne                                         |
| **Catégorie OWASP Mobile** | M8 – Code Tampering / M9 – Reverse Engineering |

**Description :**

- Aucune obfuscation : noms de classes/méthodes sémantiquement explicites.
- Décompilation JADX restitue un code quasi-équivalent au source Java.
- APK décompilable, modifiable et re-signable sans obstacle technique.

**Localisation :**
Ensemble du bytecode Dalvik.

**Impact :**
Temps d'analyse < 30 minutes pour comprendre la logique applicative.
Facilite le repackaging et la rétro-ingénierie de protocoles propriétaires.

**Remédiation :**
- Activer **ProGuard / R8** avec règles d'obfuscation agressives.
- Évaluer **DexGuard** ou **Guardsquare** pour une protection avancée.
- Implémenter la logique critique en code natif (NDK).
- Déporter la logique sensible côté serveur.

---

## D) Annexes

### D.1 — Permissions Déclarées (`AndroidManifest.xml`)

```xml
<uses-permission android:name="android.permission.INTERNET" />
<!-- Aucune permission dangereuse déclarée -->
```

| Permission | Niveau | Justification |
|---|---|---|
| `android.permission.INTERNET` | Normal | Communication réseau |
| *(aucune autre)* | — | Périmètre fonctionnel limité |

> L'absence de permissions dangereuses réduit la surface d'attaque mais
> ne compense pas les vulnérabilités identifiées.

### D.2 — Configuration de l'Activité Principale

```xml
<activity
    android:name="sg.vantagepoint.uncrackable1.MainActivity"
    android:exported="true">
    <intent-filter>
        <action android:name="android.intent.action.MAIN" />
        <category android:name="android.intent.category.LAUNCHER" />
    </intent-filter>
</activity>
```

> L'activité est exportée — elle peut être démarrée par toute application
> tierce via un Intent explicite.

### D.3 — Récapitulatif des Risques

| # | Constat | Sévérité | Effort d'exploitation |
|---|---|---|---|
| 1 | Hardcoded Secret (AES/ECB) | 🔴 Critique | Très faible |
| 2 | Root Detection contournable | 🟠 Élevée | Faible |
| 3 | Absence d'obfuscation | 🟡 Moyenne | Faible |

---

*Ce rapport a été produit dans un cadre pédagogique sur la base du
challenge OWASP UnCrackable-Level1.*
