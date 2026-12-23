"""Server texts in the language of the web page (Accept-Language: lb | de | fr | en).

The Luxembourgish text is the key. Texts with values are built with msg("{n} Ziler", n=3): the result is a
normal str (Luxembourgish, so logs, the audit and the chat reports stay as they were) that also
remembers its template, so tr() can translate it for one request. Values that are themselves texts are
translated too. Texts that are no key go through the engine phrases (PHRASES below); lb passes unchanged.
"""
import re

LANGS = ("lb", "de", "fr", "en")


class Msg(str):
    """A Luxembourgish text that keeps its template and values for translation."""

    def __new__(cls, template, **values):
        o = super().__new__(cls, template.format(**values) if values else template)
        o.template = template
        o.values = values
        return o


def msg(template, **values):
    return Msg(template, **values)


def lang_of(request):
    """First supported language of the Accept-Language header (the web page sends exactly one)."""
    h = (request.headers.get("accept-language") or "") if request is not None else ""
    for part in h.split(","):
        code = part.split(";")[0].strip().lower().split("-")[0]
        if code in LANGS:
            return code
    return "lb"


def tr(text, lang):
    if lang == "lb" or lang not in LANGS or not isinstance(text, str):
        return text
    if isinstance(text, Msg):
        tpl = T.get(text.template, {}).get(lang, text.template)
        vals = {k: tr(v, lang) for k, v in text.values.items()}
        try:
            return tpl.format(**vals)
        except (KeyError, IndexError, ValueError):
            return str(text)
    hit = T.get(text, {}).get(lang)
    return hit if hit is not None else engine_text(text, lang)


# key (lb) -> {de, fr, en}
T = {
    # --- SSH keys and host keys
    "Test-Modus: näischt gëtt geännert.": {"de": "Testmodus: es wird nichts geändert.",
                                          "fr": "Mode test : rien n'est modifié.", "en": "Test mode: nothing is changed."},
    "Numm: kleng Buschtawen, Zuelen, - an _ (max. 40).": {
        "de": "Name: Kleinbuchstaben, Ziffern, - und _ (max. 40).",
        "fr": "Nom : minuscules, chiffres, - et _ (max. 40).",
        "en": "Name: lower-case letters, digits, - and _ (max. 40)."},
    "De Schlëssel „{name}“ gëtt et schonn.": {"de": "Den Schlüssel „{name}“ gibt es schon.",
                                              "fr": "La clé « {name} » existe déjà.", "en": "The key “{name}” already exists."},
    "Schlëssel konnt net gemaach ginn.": {"de": "Der Schlüssel konnte nicht erstellt werden.",
                                         "fr": "La clé n'a pas pu être créée.", "en": "The key could not be created."},
    "Kee Schlëssel aginn.": {"de": "Kein Schlüssel eingegeben.", "fr": "Aucune clé saisie.", "en": "No key entered."},
    "De Schlëssel ass ze grouss (max. 16 KB).": {"de": "Der Schlüssel ist zu groß (max. 16 KB).",
                                                "fr": "La clé est trop volumineuse (max. 16 Ko).",
                                                "en": "The key is too large (max. 16 KB)."},
    "Dat ass kee private Schlëssel.": {"de": "Das ist kein privater Schlüssel.", "fr": "Ce n'est pas une clé privée.",
                                      "en": "That is not a private key."},
    "De Schlëssel huet e Passwuert. Patchwarden brauch e Schlëssel ouni Passwuert.": {
        "de": "Der Schlüssel hat eine Passphrase. Patchwarden braucht einen Schlüssel ohne Passphrase.",
        "fr": "La clé est protégée par une phrase de passe. Patchwarden a besoin d'une clé sans phrase de passe.",
        "en": "The key has a passphrase. Patchwarden needs a key without one."},
    "De Schlëssel ass net liesbar.": {"de": "Der Schlüssel ist nicht lesbar.", "fr": "La clé est illisible.",
                                     "en": "The key cannot be read."},
    "De Standard-Schlëssel kënnt aus /secrets a kann hei net geläscht ginn.": {
        "de": "Der Standardschlüssel kommt aus /secrets und kann hier nicht gelöscht werden.",
        "fr": "La clé par défaut vient de /secrets et ne peut pas être supprimée ici.",
        "en": "The default key comes from /secrets and cannot be deleted here."},
    "Onbekannte Schlëssel.": {"de": "Unbekannter Schlüssel.", "fr": "Clé inconnue.", "en": "Unknown key."},
    "De Schlëssel gëtt nach gebraucht vun: {hosts}": {"de": "Der Schlüssel wird noch verwendet von: {hosts}",
                                                     "fr": "La clé est encore utilisée par : {hosts}",
                                                     "en": "The key is still used by: {hosts}"},
    "Port: 1 bis 65535.": {"de": "Port: 1 bis 65535.", "fr": "Port : 1 à 65535.", "en": "Port: 1 to 65535."},
    "Keng Äntwert vum Host (Timeout).": {"de": "Keine Antwort vom Host (Timeout).",
                                        "fr": "Pas de réponse de l'hôte (délai dépassé).",
                                        "en": "No answer from the host (timeout)."},
    "Keng Host-Schlësselen kritt. Adress a Port kontrolléieren.": {
        "de": "Keine Host-Schlüssel erhalten. Adresse und Port prüfen.",
        "fr": "Aucune clé d'hôte reçue. Vérifie l'adresse et le port.",
        "en": "No host keys received. Check address and port."},
    "Keng Schlësselen ausgewielt.": {"de": "Keine Schlüssel ausgewählt.", "fr": "Aucune clé sélectionnée.",
                                    "en": "No keys selected."},
    "Ongëltege Host-Schlëssel.": {"de": "Ungültiger Host-Schlüssel.", "fr": "Clé d'hôte invalide.",
                                 "en": "Invalid host key."},
    "Dee Host-Schlëssel steet net an der verwalter Lëscht.": {
        "de": "Dieser Host-Schlüssel steht nicht in der verwalteten Liste.",
        "fr": "Cette clé d'hôte ne figure pas dans la liste gérée.",
        "en": "That host key is not in the managed list."},
    "{what}: ongëltege SSH-Benotzer.": {"de": "{what}: ungültiger SSH-Benutzer.", "fr": "{what} : utilisateur SSH invalide.",
                                       "en": "{what}: invalid SSH user."},
    "{what}: Port 1 bis 65535.": {"de": "{what}: Port 1 bis 65535.", "fr": "{what} : port 1 à 65535.",
                                 "en": "{what}: port 1 to 65535."},
    "{what}: ongëltege Sprong-Host.": {"de": "{what}: ungültiger Jump-Host.", "fr": "{what} : hôte de rebond invalide.",
                                      "en": "{what}: invalid jump host."},
    "{what}: de Schlëssel „{key}“ gëtt et net.": {"de": "{what}: den Schlüssel „{key}“ gibt es nicht.",
                                                 "fr": "{what} : la clé « {key} » n'existe pas.",
                                                 "en": "{what}: the key “{key}” does not exist."},
    "{what}: Sprong-Host „{jump}“ ass net bekannt.": {"de": "{what}: Jump-Host „{jump}“ ist nicht bekannt.",
                                                     "fr": "{what} : l'hôte de rebond « {jump} » est inconnu.",
                                                     "en": "{what}: jump host “{jump}” is not known."},
    "{what}: d'Sprong-Hosts dréien sech am Krees.": {"de": "{what}: die Jump-Hosts bilden eine Schleife.",
                                                    "fr": "{what} : les hôtes de rebond forment une boucle.",
                                                    "en": "{what}: the jump hosts form a loop."},
    "Den Host-Schlëssel huet geännert – kontrolléieren an nei ophuelen.": {
        "de": "Der Host-Schlüssel hat sich geändert – prüfen und neu abrufen.",
        "fr": "La clé d'hôte a changé – vérifie-la et récupère-la à nouveau.",
        "en": "The host key has changed – check it and fetch it again."},
    "Host-Schlëssel net bekannt – ophuelen.": {"de": "Host-Schlüssel nicht bekannt – abrufen.",
                                              "fr": "Clé d'hôte inconnue – la récupérer.",
                                              "en": "Host key not known – fetch it."},
    "Login refuséiert: de Schlëssel ass um Host net an authorized_keys.": {
        "de": "Login abgelehnt: der Schlüssel steht auf dem Host nicht in authorized_keys.",
        "fr": "Connexion refusée : la clé n'est pas dans authorized_keys sur l'hôte.",
        "en": "Login refused: the key is not in authorized_keys on the host."},
    # --- requests, generic
    "Ongëlteg Ufro.": {"de": "Ungültige Anfrage.", "fr": "Requête invalide.", "en": "Invalid request."},
    "Ze grouss.": {"de": "Zu groß.", "fr": "Trop volumineux.", "en": "Too large."},
    "forbidden": {"de": "Nicht erlaubt.", "fr": "Interdit.", "en": "Forbidden."},
    "Test-Modus: keen Scan.": {"de": "Testmodus: kein Scan.", "fr": "Mode test : pas de scan.", "en": "Test mode: no scan."},
    "Et leeft schonn eppes (Scan oder Update).": {
        "de": "Es läuft schon etwas (Scan oder Update).",
        "fr": "Une opération est déjà en cours (scan ou mise à jour).",
        "en": "Something is already running (scan or update)."},
    # --- login, account
    "Ze vill falsch Versich. Waart 5 Minutten.": {
        "de": "Zu viele Fehlversuche. Warte 5 Minuten.",
        "fr": "Trop de tentatives échouées. Attends 5 minutes.",
        "en": "Too many failed attempts. Wait 5 minutes."},
    "Benotzer oder Passwuert falsch.": {
        "de": "Benutzer oder Passwort falsch.", "fr": "Utilisateur ou mot de passe incorrect.",
        "en": "Wrong user name or password."},
    "Code vun der Authenticator-App aginn.": {
        "de": "Code aus der Authenticator-App eingeben.", "fr": "Saisis le code de l'application d'authentification.",
        "en": "Enter the code from your authenticator app."},
    "De Code stëmmt net.": {"de": "Der Code stimmt nicht.", "fr": "Le code est incorrect.", "en": "The code is wrong."},
    "OIDC ass net agestallt.": {"de": "OIDC ist nicht eingerichtet.", "fr": "OIDC n'est pas configuré.",
                                "en": "OIDC is not set up."},
    "Login ofgelaf. Probéier nach eng Kéier.": {
        "de": "Anmeldung abgelaufen. Versuch es noch einmal.", "fr": "Connexion expirée. Réessaie.",
        "en": "Login expired. Please try again."},
    "OIDC-Äntwert stëmmt net (nonce/aud).": {
        "de": "OIDC-Antwort stimmt nicht (nonce/aud).", "fr": "Réponse OIDC invalide (nonce/aud).",
        "en": "OIDC response does not match (nonce/aud)."},
    "OIDC huet keen 'sub' geschéckt.": {"de": "OIDC hat kein 'sub' geschickt.", "fr": "OIDC n'a pas envoyé de 'sub'.",
                                        "en": "OIDC sent no 'sub'."},
    "Däi Kont huet keen Zougang zum Patchwarden.": {
        "de": "Dein Konto hat keinen Zugang zu Patchwarden.", "fr": "Ton compte n'a pas accès à Patchwarden.",
        "en": "Your account has no access to Patchwarden."},
    "Dëse Kont ass gespaart.": {"de": "Dieses Konto ist gesperrt.", "fr": "Ce compte est bloqué.",
                                "en": "This account is locked."},
    "OIDC-Feeler, kuck de Log.": {"de": "OIDC-Fehler, siehe Log.", "fr": "Erreur OIDC, voir le journal.",
                                  "en": "OIDC error, see the log."},
    "Dëse Kont gëtt iwwer OIDC verwalt.": {
        "de": "Dieses Konto wird über OIDC verwaltet.", "fr": "Ce compte est géré via OIDC.",
        "en": "This account is managed through OIDC."},
    "Dat aalt Passwuert stëmmt net.": {"de": "Das alte Passwort stimmt nicht.",
                                       "fr": "L'ancien mot de passe est incorrect.", "en": "The old password is wrong."},
    "Passwuert falsch.": {"de": "Passwort falsch.", "fr": "Mot de passe incorrect.", "en": "Wrong password."},
    "D'Passwuert muss op d'mannst 12 Zeechen hunn.": {
        "de": "Das Passwort muss mindestens 12 Zeichen haben.",
        "fr": "Le mot de passe doit comporter au moins 12 caractères.",
        "en": "The password must have at least 12 characters."},
    "D'Passwuert ass ze laang.": {"de": "Das Passwort ist zu lang.", "fr": "Le mot de passe est trop long.",
                                  "en": "The password is too long."},
    # --- users
    "Benotzernumm: Buschtawen, Zuelen, . _ -": {
        "de": "Benutzername: Buchstaben, Ziffern, . _ -", "fr": "Nom d'utilisateur : lettres, chiffres, . _ -",
        "en": "User name: letters, digits, . _ -"},
    "Ongëlteg Roll.": {"de": "Ungültige Rolle.", "fr": "Rôle invalide.", "en": "Invalid role."},
    "Dee Benotzer gëtt et schonn.": {"de": "Diesen Benutzer gibt es schon.", "fr": "Cet utilisateur existe déjà.",
                                     "en": "This user already exists."},
    "Onbekannte Benotzer.": {"de": "Unbekannter Benutzer.", "fr": "Utilisateur inconnu.", "en": "Unknown user."},
    "De leschten Admin kann net erofgestuft ginn.": {
        "de": "Der letzte Admin kann nicht herabgestuft werden.", "fr": "Le dernier admin ne peut pas être rétrogradé.",
        "en": "The last admin cannot be demoted."},
    "De leschten Admin kann net gespaart ginn.": {
        "de": "Der letzte Admin kann nicht gesperrt werden.", "fr": "Le dernier admin ne peut pas être bloqué.",
        "en": "The last admin cannot be locked."},
    "OIDC-Konten hu keent Passwuert hei.": {
        "de": "OIDC-Konten haben hier kein Passwort.", "fr": "Les comptes OIDC n'ont pas de mot de passe ici.",
        "en": "OIDC accounts have no password here."},
    "Du kanns dech net selwer läschen.": {"de": "Du kannst dich nicht selbst löschen.",
                                          "fr": "Tu ne peux pas te supprimer toi-même.",
                                          "en": "You cannot delete yourself."},
    "De leschten Admin kann net geläscht ginn.": {
        "de": "Der letzte Admin kann nicht gelöscht werden.", "fr": "Le dernier admin ne peut pas être supprimé.",
        "en": "The last admin cannot be deleted."},
    # --- items, runs, targets, backups
    "Dësen Update gëtt et net méi.": {"de": "Dieses Update gibt es nicht mehr.",
                                      "fr": "Cette mise à jour n'existe plus.", "en": "This update no longer exists."},
    "Onbekannt Zil.": {"de": "Unbekanntes Ziel.", "fr": "Cible inconnue.", "en": "Unknown target."},
    "Onbekannte Laf.": {"de": "Unbekannter Lauf.", "fr": "Exécution inconnue.", "en": "Unknown run."},
    "Ongëltege Backup.": {"de": "Ungültiges Backup.", "fr": "Sauvegarde invalide.", "en": "Invalid backup."},
    "Ongëlteg Adress.": {"de": "Ungültige Adresse.", "fr": "Adresse invalide.", "en": "Invalid address."},
    "Keng Äntwert iwwer SSH.": {"de": "Keine Antwort über SSH.", "fr": "Pas de réponse via SSH.",
                                "en": "No answer over SSH."},
    "Datum fir d'Verschiewen feelt.": {"de": "Datum zum Verschieben fehlt.", "fr": "La date de report manque.",
                                       "en": "The snooze date is missing."},
    "Den Datum muss an der Zukunft leien.": {"de": "Das Datum muss in der Zukunft liegen.",
                                             "fr": "La date doit être dans le futur.",
                                             "en": "The date must be in the future."},
    "{name} gëtt grad gemaach, dat kann een net méi stoppen.": {
        "de": "{name} wird gerade aktualisiert, das lässt sich nicht mehr stoppen.",
        "fr": "{name} est en cours de mise à jour, impossible de l'arrêter.",
        "en": "{name} is being updated right now and can no longer be stopped."},
    "Deen Numm huet schonn en Agent fir en anere System.": {
        "de": "Dieser Name hat schon einen Agenten für ein anderes System.",
        "fr": "Ce nom a déjà un agent pour un autre système.", "en": "That name already has an agent for another system."},
    "D'Lëscht huet sech geännert. Kuck nach eng Kéier.": {
        "de": "Die Liste hat sich geändert. Schau noch einmal.", "fr": "La liste a changé. Vérifie à nouveau.",
        "en": "The list has changed. Please check again."},
    "elo installéieren, Neistart méi spéit": {"de": "jetzt installieren, Neustart später",
                                               "fr": "installer maintenant, redémarrer plus tard",
                                               "en": "install now, restart later"},
    "{n} Updates: {what}.": {"de": "{n} Updates: {what}.", "fr": "{n} mises à jour : {what}.",
                             "en": "{n} updates: {what}."},
    "Näischt ze maachen: {n} schonn erleedegt, ewechgeholl.": {
        "de": "Nichts zu tun: {n} schon erledigt, entfernt.", "fr": "Rien à faire : {n} déjà réglé(s), retiré(s).",
        "en": "Nothing to do: {n} already settled, removed."},
    " {n} hu sech geännert a goufen net matgeholl.": {
        "de": " {n} haben sich geändert und wurden nicht übernommen.",
        "fr": " {n} ont changé et n'ont pas été prises en compte.",
        "en": " {n} had changed and were left out."},
    "elo maachen": {"de": "jetzt ausführen", "fr": "maintenant", "en": "now"},
    "fir d'Nuecht": {"de": "für die Nacht", "fr": "pour la nuit", "en": "for tonight"},
    "net maachen": {"de": "nicht ausführen", "fr": "ne pas faire", "en": "rejected"},
    "zréck op op": {"de": "wieder offen", "fr": "de nouveau ouvertes", "en": "reopened"},
    "verschafft bis {until}": {"de": "verschoben bis {until}", "fr": "reportées au {until}", "en": "snoozed until {until}"},
    "RustFS: {e}": {"de": "RustFS: {e}", "fr": "RustFS : {e}", "en": "RustFS: {e}"},
    "Préiwung feelgeschloen: {e}": {"de": "Prüfung fehlgeschlagen: {e}", "fr": "Échec de la vérification : {e}",
                                    "en": "Check failed: {e}"},
    # --- settings validation
    "{what}: Zäit als HH:MM aginn.": {"de": "{what}: Zeit als HH:MM eingeben.", "fr": "{what} : saisis l'heure au format HH:MM.",
                                      "en": "{what}: enter the time as HH:MM."},
    "{what}: eng Zuel aginn.": {"de": "{what}: eine Zahl eingeben.", "fr": "{what} : saisis un nombre.",
                                "en": "{what}: enter a number."},
    "{what}: tëscht {lo} an {hi}.": {"de": "{what}: zwischen {lo} und {hi}.", "fr": "{what} : entre {lo} et {hi}.",
                                     "en": "{what}: between {lo} and {hi}."},
    "{what}: Numm an Adress kontrolléieren.": {"de": "{what}: Name und Adresse prüfen.",
                                               "fr": "{what} : vérifie le nom et l'adresse.",
                                               "en": "{what}: check name and address."},
    "{what}: ongëltegen Typ.": {"de": "{what}: ungültiger Typ.", "fr": "{what} : type invalide.",
                                "en": "{what}: invalid type."},
    "Max. Image-Gréisst: eng Zuel aginn.": {"de": "Max. Image-Größe: eine Zahl eingeben.",
                                            "fr": "Taille d'image max. : saisis un nombre.",
                                            "en": "Max. image size: enter a number."},
    "Max. Image-Gréisst: tëscht 0,5 an 200 GB.": {"de": "Max. Image-Größe: zwischen 0,5 und 200 GB.",
                                                  "fr": "Taille d'image max. : entre 0,5 et 200 Go.",
                                                  "en": "Max. image size: between 0.5 and 200 GB."},
    "Ausnahmen: nëmmen Containernimm.": {"de": "Ausnahmen: nur Containernamen.",
                                         "fr": "Exceptions : uniquement des noms de conteneurs.",
                                         "en": "Exceptions: container names only."},
    "libvirt: ongëlteg.": {"de": "libvirt: ungültig.", "fr": "libvirt : invalide.", "en": "libvirt: invalid."},
    "Hermes-API: nëmmen IP-Adressen.": {"de": "Hermes-API: nur IP-Adressen.", "fr": "API Hermes : adresses IP uniquement.",
                                        "en": "Hermes API: IP addresses only."},
    "OIDC: Rollen sinn viewer, approver oder admin.": {
        "de": "OIDC: Rollen sind viewer, approver oder admin.", "fr": "OIDC : les rôles sont viewer, approver ou admin.",
        "en": "OIDC: roles are viewer, approver or admin."},
    "OIDC: Standard-Roll ongëlteg.": {"de": "OIDC: Standardrolle ungültig.", "fr": "OIDC : rôle par défaut invalide.",
                                      "en": "OIDC: invalid default role."},
    "OIDC: den Issuer muss mat https:// ufänken.": {
        "de": "OIDC: der Issuer muss mit https:// beginnen.", "fr": "OIDC : l'issuer doit commencer par https://.",
        "en": "OIDC: the issuer must start with https://."},
    "OIDC: Issuer a Client-ID sinn néideg.": {"de": "OIDC: Issuer und Client-ID sind nötig.",
                                              "fr": "OIDC : issuer et client ID sont requis.",
                                              "en": "OIDC: issuer and client ID are required."},
    "Adress vun der Säit: z.B. https://patchwarden.example.org": {
        "de": "Adresse der Seite: z. B. https://patchwarden.example.org",
        "fr": "Adresse du site : p. ex. https://patchwarden.example.org",
        "en": "Page address: e.g. https://patchwarden.example.org"},
    "Den Numm feelt oder ass ze laang.": {"de": "Der Name fehlt oder ist zu lang.",
                                          "fr": "Le nom manque ou est trop long.",
                                          "en": "The name is missing or too long."},
    "Deen Numm gëtt et schonn.": {"de": "Diesen Namen gibt es schon.", "fr": "Ce nom existe déjà.",
                                  "en": "That name already exists."},
    "Gruppennumm: héchstens 40 Zeechen.": {"de": "Gruppenname: höchstens 40 Zeichen.", "fr": "Nom du groupe : 40 caractères au plus.",
                                          "en": "Group name: at most 40 characters."},
    "Fir Agenten muss d'Adress vu baussen (app.public_url) agestallt sinn.": {
        "de": "Für Agenten muss die Adresse von außen (app.public_url) eingestellt sein.",
        "fr": "Pour les agents, l'adresse extérieure (app.public_url) doit être réglée.",
        "en": "Agents need the address from outside (app.public_url)."},
    "Numm vum Host: Buschtawen, Zifferen, Punkt a Strécher.": {
        "de": "Name des Hosts: Buchstaben, Ziffern, Punkt und Striche.", "fr": "Nom de l'hôte : lettres, chiffres, point et tirets.",
        "en": "Host name: letters, digits, dot and dashes."},
    "Op dësem Host leeft de Patchwarden selwer, do brauch et keen Agent.": {
        "de": "Auf diesem Host läuft Patchwarden selbst, da braucht es keinen Agenten.",
        "fr": "Patchwarden tourne lui-même sur cet hôte, pas besoin d'agent.", "en": "Patchwarden itself runs on this host, it needs no agent."},
    "Ze vill Umeldungen op eemol. Probéier nach eng Kéier.": {
        "de": "Zu viele Anmeldungen auf einmal. Versuche es noch einmal.", "fr": "Trop de connexions à la fois. Réessaie.",
        "en": "Too many sign-ins at once. Try again."},
    # field names used in the messages above
    "Scan": {"de": "Scan", "fr": "Scan", "en": "Scan"},
    "Nuecht-Laf": {"de": "Nachtlauf", "fr": "Exécution nocturne", "en": "Night run"},
    "Leschten Start": {"de": "Spätester Start", "fr": "Démarrage au plus tard", "en": "Latest start"},
    "Leschten PVE-Start": {"de": "Spätester PVE-Start", "fr": "Démarrage PVE au plus tard", "en": "Latest PVE start"},
    "Leschten Unraid-Start": {"de": "Spätester Unraid-Start", "fr": "Démarrage Unraid au plus tard", "en": "Latest Unraid start"},
    "Stabil Zäit": {"de": "Stabilzeit", "fr": "Durée de stabilité", "en": "Stability period"},
    "Rollback-Deeg": {"de": "Rollback-Tage", "fr": "Jours de rollback", "en": "Rollback days"},
    "Fräi Plaz": {"de": "Freier Speicher", "fr": "Espace libre", "en": "Free space"},
    "Rapport": {"de": "Bericht", "fr": "Rapport", "en": "Report"},
    "Sessioun": {"de": "Sitzung", "fr": "Session", "en": "Session"},
    # --- dashboard "Opgepasst"
    "Leschte Laf: {failed} Feeler, {rolledback} zréckgerullt": {
        "de": "Letzter Lauf: {failed} Fehler, {rolledback} zurückgerollt",
        "fr": "Dernière exécution : {failed} erreurs, {rolledback} restaurées (rollback)",
        "en": "Last run: {failed} failed, {rolledback} rolled back"},
    "{n} Programmversioune kréien keng Sécherheets-Updates méi": {
        "de": "{n} Programmversionen bekommen keine Sicherheitsupdates mehr",
        "fr": "{n} versions de programmes ne reçoivent plus de mises à jour de sécurité",
        "en": "{n} program versions no longer get security updates"},
    "{n} dréngend Updates waarden op eng Decisioun": {
        "de": "{n} dringende Updates warten auf eine Entscheidung",
        "fr": "{n} mises à jour urgentes attendent une décision",
        "en": "{n} urgent updates are waiting for a decision"},
    "{n} Updates goufen am leschte Laf iwwersprongen": {
        "de": "{n} Updates wurden im letzten Lauf übersprungen",
        "fr": "{n} mises à jour ont été ignorées lors de la dernière exécution",
        "en": "{n} updates were skipped in the last run"},
    "{n} Ziler mat Scan-Feeler": {"de": "{n} Ziele mit Scan-Fehler", "fr": "{n} cibles avec erreur de scan",
                                  "en": "{n} targets with scan errors"},
    "De leschte Scan ass méi al wéi 30 Stonnen": {
        "de": "Der letzte Scan ist älter als 30 Stunden", "fr": "Le dernier scan date de plus de 30 heures",
        "en": "The last scan is more than 30 hours old"},
    "Den Nuecht-Laf ass ausgeschalt": {"de": "Der Nachtlauf ist ausgeschaltet",
                                       "fr": "L'exécution nocturne est désactivée", "en": "The night run is off"},
    "Mat Authentik aloggen": {"de": "Mit Authentik anmelden", "fr": "Se connecter avec Authentik",
                              "en": "Sign in with Authentik"},
}


# --- texts of the engine (scan, night run, backup). They are stored ready-made in items.json and nights/*.json and
# often put together from parts ("40 Paketer, nei gestart, Servicer ok"), so they are translated phrase by phrase.
# Names, versions and raw command output in between stay as they are. New engine text -> add its phrases here.
# phrase (lb) -> (de, fr, en)
PHRASES = {
    # what an update is
    "neit Image": ("neues Image", "nouvelle image", "new image"),
    "Paketer": ("Pakete", "paquets", "packages"),
    "Sécherheet": ("Sicherheit", "sécurité", "security"),
    # why the robot does not do it
    "nach net automatesch": ("noch nicht automatisch", "pas encore automatique", "not automatic yet"),
    "net automatesch": ("nicht automatisch", "pas automatique", "not automatic"),
    "Etapp": ("Etappe", "étape", "stage"),
    "Docker op": ("Docker auf", "Docker sur", "Docker on"),
    "gëtt net automatesch gemaach (eegen Prozedur / Patchwarden hänkt drun)": (
        "wird nicht automatisch gemacht (eigene Prozedur / Patchwarden hängt davon ab)", "n'est pas fait automatiquement (procédure propre / Patchwarden en dépend)",
        "is not done automatically (separate procedure / Patchwarden depends on it)"),
    "Datebank op engem bewegleche Tag": (
        "Datenbank auf einem beweglichen Tag", "base de données sur un tag flottant",
        "database on a floating tag"),
    "kéint eng nei Haaptversioun sinn, mat der Hand": (
        "könnte eine neue Hauptversion sein, von Hand", "pourrait être une nouvelle version majeure, à la main",
        "could be a new major version, do it by hand"),
    "Image op en Digest fixéiert": ("Image auf einen Digest fixiert", "image fixée sur un digest",
                                    "image pinned to a digest"),
    "mat der Hand gestart": ("von Hand gestartet", "démarré à la main", "started by hand"),
    "mat der Hand": ("von Hand", "à la main", "by hand"),
    "gëtt et net méi": ("gibt es nicht mehr", "n'existe plus", "no longer exists"),
    "Nextcloud-AIO-Mastercontainer feelt": ("Nextcloud-AIO-Mastercontainer fehlt",
                                            "le mastercontainer Nextcloud AIO manque",
                                            "Nextcloud AIO mastercontainer is missing"),
    "gëtt vun der Nextcloud AppAPI verwalt – an Nextcloud ënner Apps aktualiséieren": (
        "wird von der Nextcloud AppAPI verwaltet – in Nextcloud unter Apps aktualisieren",
        "géré par Nextcloud AppAPI – à mettre à jour dans Nextcloud sous Applications",
        "managed by the Nextcloud AppAPI – update it in Nextcloud under Apps"),
    "weder Unraid-Template nach Compose": ("weder Unraid-Template noch Compose", "ni modèle Unraid ni Compose",
                                           "neither Unraid template nor Compose"),
    "Compose-Labelen onvollstänneg": ("Compose-Labels unvollständig", "labels Compose incomplets",
                                      "Compose labels incomplete"),
    "den Update géif Paketer ewechhuelen": ("das Update würde Pakete entfernen",
                                           "la mise à jour supprimerait des paquets", "the update would remove packages"),
    "onbekannte VPS": ("unbekannter VPS", "VPS inconnu", "unknown VPS"),
    "onbekannten Unraid": ("unbekannter Unraid", "Unraid inconnu", "unknown Unraid"),
    "de PVE-Node virdrun huet net geklappt – als éischt deen nokucken": (
        "beim PVE-Node davor hat es nicht geklappt – erst den prüfen", "le nœud PVE précédent a échoué – le vérifier d'abord",
        "the PVE node before it failed – check that one first"),
    "HA-Servicer sinn nach um Réckelen – méi spéit nach eng Kéier": (
        "HA-Dienste ziehen noch um – später noch einmal", "des services HA migrent encore – réessayer plus tard",
        "HA services are still moving – try again later"),
    "Waarden, bis de Cluster roueg ass": ("Warten, bis der Cluster ruhig ist", "Attente que le cluster soit stable",
                                          "Waiting for the cluster to settle"),
    "nëmmen ee PVE-Node pro Nuecht – déi nächst Nuecht": (
        "nur ein PVE-Node pro Nacht – nächste Nacht", "un seul nœud PVE par nuit – la nuit prochaine",
        "only one PVE node per night – next night"),
    "dës Nuecht gouf schonn e PVE-Node gemaach – déi nächst Nuecht": (
        "heute Nacht wurde schon ein PVE-Node aktualisiert – nächste Nacht", "un nœud PVE a déjà été fait cette nuit – la nuit prochaine",
        "a PVE node was already updated tonight – next night"),
    "Cluster net gesond": ("Cluster nicht gesund", "cluster en mauvais état", "cluster not healthy"),
    "Cluster ouni Quorum": ("Cluster ohne Quorum", "cluster sans quorum", "cluster without quorum"),
    "Node am Maintenance": (
        "Node im Wartungsmodus", "nœud en mode maintenance",
        "node in maintenance mode"),
    "HA-Servicer am Feeler": ("HA-Dienste im Fehlerzustand", "services HA en erreur", "HA services in error"),
    "Array net gestart": ("Array nicht gestartet", "array non démarré", "array not started"),
    "Parity-Check / Rebuild leeft": ("Parity-Check / Rebuild läuft", "contrôle de parité / reconstruction en cours",
                                     "parity check / rebuild running"),
    "Zäitfënster eriwwer": ("Zeitfenster vorbei", "fenêtre horaire dépassée", "time window is over"),
    "Net gemaach": ("Nicht gemacht", "Pas fait", "Not done"),
    "brauch d'Hand – de Rescht vun der Nuecht gouf gestoppt": (
        "braucht manuellen Eingriff – der Rest der Nacht wurde gestoppt", "nécessite une intervention – le reste de la nuit a été arrêté",
        "needs manual action – the rest of the night was stopped"),
    "Scan oder Nuetslaf leeft schonn": (
        "Scan oder Nachtlauf läuft schon", "un scan ou une exécution nocturne est déjà en cours",
        "a scan or night run is already running"),
    # steps of a run
    "AIO: Backup an Update": ("AIO: Backup und Update", "AIO : sauvegarde et mise à jour", "AIO: backup and update"),
    "2. Laf nom Mastercontainer-Update": ("2. Lauf nach dem Mastercontainer-Update",
                                          "2e passage après la mise à jour du mastercontainer",
                                          "2nd pass after the mastercontainer update"),
    "Gesondheets-Check": ("Gesundheitscheck", "contrôle de santé", "Health check"),
    "Zréckrollen": (
        "Zurückrollen", "Rollback",
        "Rolling back"),
    "Ofhängeg Container nei erstallt": ("Abhängige Container neu erstellt", "Conteneurs dépendants recréés",
                                        "Dependent containers recreated"),
    "Servicer op aner Node réckelen": (
        "Dienste auf andere Nodes migrieren", "Migration des services vers d'autres nœuds",
        "Migrating services to other nodes"),
    "Neistart": (
        "Neustart", "Redémarrage",
        "Reboot"),
    "Kontroll": (
        "Kontrolle", "Contrôle",
        "Check"),
    "Nei Versiounen androen": ("Neue Versionen eintragen", "Enregistrement des nouvelles versions",
                               "Recording the new versions"),
    "Software-Lëscht feelt": ("Softwareliste fehlt", "liste de logiciels manquante", "software list is missing"),
    "ass net verbonnen": ("ist nicht verbunden", "n'est pas connecté", "is not connected"),
    "huet net geäntwert": ("hat nicht geantwortet", "n'a pas répondu", "did not answer"),
    "den Agent aktualiséiert een, andeems een en nei installéiert": (
        "den Agenten aktualisiert man, indem man ihn neu installiert", "l'agent se met à jour en le réinstallant",
        "the agent is updated by installing it again"),
    "Compose-Labele kommen aus dem Image selwer": ("Compose-Labels kommen aus dem Image selbst",
        "les labels Compose viennent de l'image elle-même", "the compose labels come from the image itself"),
    "onverständlecht Resultat": ("unverständliches Resultat", "résultat incompréhensible", "result not understood"),
    "Späicherplaz": ("Speicherplatz", "Espace disque", "Disk space"),
    "Keng Plaz": ("Kein Speicherplatz", "Pas d'espace disque", "No disk space"),
    "Keng Plaz op": ("Kein Speicherplatz auf", "Pas d'espace disque sur", "No disk space on"),
    "keng nei Datei méiglech": ("keine neue Datei möglich", "aucun nouveau fichier possible", "no new file possible"),
    "nëmmen": ("nur", "seulement", "only"),
    "GB fräi": ("GB frei", "Go libres", "GB free"),
    "GB néideg": ("GB nötig", "Go nécessaires", "GB needed"),
    "näischt méi ugefaangen": ("nichts mehr angefangen", "plus rien n'a été commencé", "nothing more was started"),
    "Nei Sécherheetslücken": ("Neue Sicherheitslücken", "Nouvelles failles de sécurité",
        "New vulnerabilities"),
    "gëtt schonn ausgenotzt": ("wird schon ausgenutzt", "déjà exploitée",
        "already exploited"),
    "nach kee Fix": ("noch kein Fix", "pas encore de correctif",
        "no fix yet"),
    "an nach": ("und noch", "et encore",
        "and"),
    "aner": ("andere", "autres",
        "more"),
    "Nuetslaf gestoppt": ("Nachtlauf gestoppt", "Exécution nocturne arrêtée",
        "Night run stopped"),
    "nees an der Rei": ("wieder in Ordnung", "de nouveau en ordre",
        "fine again"),
    "ass ofgebrach": ("wurde abgebrochen", "a été interrompu",
        "broke off"),
    "De Scan": ("Der Scan", "Le scan",
        "The scan"),
    "Den Nuetslaf": ("Der Nachtlauf", "L'exécution nocturne",
        "The night run"),
    "D'Sich no neie Lücken": ("Die Suche nach neuen Lücken", "La recherche de nouvelles failles",
        "The search for new vulnerabilities"),
    "waart": ("wartet", "en attente", "waiting"),
    # results: containers
    "Container feelt": ("Container fehlt", "conteneur manquant", "container is missing"),
    "war virdrun gestoppt": ("war vorher gestoppt", "était arrêté avant", "was stopped before"),
    "leeft net": ("läuft nicht", "ne fonctionne pas", "not running"),
    "leeft": ("läuft", "en marche", "running"),
    "huet sech nei gestart": ("hat sich neu gestartet", "a redémarré tout seul", "restarted by itself"),
    "net gesond bannent 5 Minutten": ("nicht gesund innerhalb von 5 Minuten", "pas en bonne santé après 5 minutes",
                                      "not healthy within 5 minutes"),
    "näischt geännert, al Versioun leeft weider": ("nichts geändert, alte Version läuft weiter",
                                                  "rien de modifié, l'ancienne version continue",
                                                  "nothing changed, the old version keeps running"),
    "Test: Zréckrollen erzwongen": (
        "Test: Zurückrollen erzwungen", "Test : rollback forcé",
        "Test: rollback forced"),
    "mam AIO-Update": ("mit dem AIO-Update", "avec la mise à jour AIO", "with the AIO update"),
    "AIO-Interface kucken (Backup ass do)": ("AIO-Oberfläche prüfen (Backup ist da)",
                                             "vérifier l'interface AIO (sauvegarde disponible)",
                                             "check the AIO interface (backup exists)"),
    "AIO-Skript mat Feeler, Container lafen": ("AIO-Skript mit Fehler, Container laufen",
                                               "erreur du script AIO, les conteneurs tournent",
                                               "AIO script failed, containers are running"),
    "Backup gemaach": ("Backup gemacht", "sauvegarde faite", "backup done"),
    "Container nei": (
        "Container neu", "conteneurs recréés",
        "containers recreated"),
    # results: packages, nodes, Unraid
    "nei gestart": ("neu gestartet", "redémarré", "rebooted"),
    "um Stick": ("auf dem Stick", "sur la clé USB", "on the flash drive"),
    "Windows-Updates": ("Windows-Updates", "mises à jour Windows", "Windows updates"),
    "keen Wiederherstellungspunkt": ("kein Wiederherstellungspunkt", "pas de point de restauration", "no restore point"),
    "Wiederherstellungspunkt": ("Wiederherstellungspunkt", "point de restauration", "restore point"),
    "Windows bitt dës Updates net méi un": ("Windows bietet diese Updates nicht mehr an",
                                            "Windows ne propose plus ces mises à jour", "Windows no longer offers these updates"),
    "näischt installéiert": ("nichts installiert", "rien installé", "nothing installed"),
    "net installéiert": ("nicht installiert", "pas installé", "not installed"),
    "Updates installéiert, Neistart mat der Hand": ("Updates installiert, Neustart von Hand",
                                                    "mises à jour installées, redémarrer à la main",
                                                    "updates installed, restart by hand"),
    "Eroflueden": ("Herunterladen", "Téléchargement", "Downloading"),
    "keng Updates am Optrag": ("keine Updates im Auftrag", "aucune mise à jour dans l'ordre", "no updates in the order"),
    "Simulatioun": ("Simulation", "Simulation", "Simulation"),
    "näischt méi ze maachen": ("nichts mehr zu tun", "plus rien à faire", "nothing left to do"),
    "kee bekannte Paketmanager": ("kein bekannter Paketmanager", "aucun gestionnaire de paquets connu", "no known package manager"),
    "onbekannte Paketmanager": ("unbekannter Paketmanager", "gestionnaire de paquets inconnu", "unknown package manager"),
    "eroflueden ouni installéieren geet net": ("herunterladen ohne installieren geht nicht",
                                               "télécharger sans installer n'est pas possible",
                                               "downloading without installing is not possible"),
    "keen Backup vun /etc": ("kein Backup von /etc", "pas de sauvegarde de /etc", "no backup of /etc"),
    "Neistart ausstoend": ("Neustart ausstehend", "redémarrage en attente", "restart pending"),
    "Agent gëtt nei gestart": ("Agent wird neu gestartet", "l'agent redémarre", "agent is restarting"),
    "Agent gouf net nei gestart, al Versioun leeft weider": ("Agent wurde nicht neu gestartet, alte Version läuft weiter",
        "l'agent n'a pas redémarré, l'ancienne version continue", "agent was not restarted, the old version keeps running"),
    "leeft schonn op där neier Versioun": ("läuft schon in der neuen Version", "tourne déjà dans la nouvelle version",
        "already runs the new version"),
    "neien Agent ass net stabil gelaf, alen leeft erëm": ("neuer Agent lief nicht stabil, alter läuft wieder",
        "le nouvel agent n'est pas resté stable, l'ancien tourne à nouveau", "new agent did not stay up, the old one runs again"),
    "neien Agent leeft": ("neuer Agent läuft", "le nouvel agent tourne", "new agent is running"),
    "Agent-Container onbekannt no dem Update": ("Agent-Container nach dem Update unbekannt",
        "conteneur de l'agent inconnu après la mise à jour", "agent container unknown after the update"),
    "neit Image net fonnt": ("neues Image nicht gefunden", "nouvelle image introuvable", "new image not found"),
    "Neistart net méi néideg": ("Neustart nicht mehr nötig", "redémarrage plus nécessaire", "restart no longer needed"),
    "installéiert": ("installiert", "installé", "installed"),
    "manner wéi 1 GB fräi": ("weniger als 1 GB frei", "moins de 1 Go libre", "less than 1 GB free"),
    "nom Neistart": ("nach dem Neustart", "après le redémarrage", "after the restart"),
    "Servicer ok": ("Dienste ok", "services ok", "services ok"),
    "Servicer net méi um Lafen": ("Dienste laufen nicht mehr", "services arrêtés", "services no longer running"),
    "Container net méi um Lafen": ("Container laufen nicht mehr", "conteneurs arrêtés", "containers no longer running"),
    "nei gescheitert": (
        "neu ausgefallen", "nouveaux échecs",
        "newly failed"),
    "Snapshot zréck, leeft": ("Snapshot zurückgesetzt, läuft", "snapshot restauré, en marche",
                              "snapshot restored, running"),
    "no dem Neistart net erëm do": (
        "nach dem Neustart nicht wieder da", "pas revenu après le redémarrage",
        "did not come back after the reboot"),
    "kee SSH": ("kein SSH", "pas de SSH", "no SSH"),
    "apt gescheitert": ("apt fehlgeschlagen", "échec d'apt", "apt failed"),
    "HA-Servicer verloossen den Node net": ("HA-Dienste verlassen den Node nicht", "les services HA ne quittent pas le nœud",
                                           "HA services do not leave the node"),
    "Gebonne Servicer stoppen": ("An den Node gebundene Dienste stoppen", "Arrêt des services épinglés au nœud",
                                 "Stopping services pinned to the node"),
    "Gebonne Servicer starten": ("An den Node gebundene Dienste starten", "Démarrage des services épinglés au nœud",
                                 "Starting services pinned to the node"),
    "HA-Servicer däerf op keen anere Node, pve.pinned feelt": (
        "HA-Dienst darf auf keinen anderen Node, pve.pinned fehlt", "service HA interdit sur les autres nœuds, pve.pinned manquant",
        "HA service is not allowed on any other node; pve.pinned is missing"),
    "HA-Status net": ("HA-Status nicht", "état HA différent de", "HA state is not"),
    "net gesond no 10 Min.": ("nicht gesund nach 10 Min.", "pas en bonne santé après 10 min", "not healthy after 10 min"),
    "gestoppt": ("gestoppt", "arrêté", "stopped"),
    "pauséiert": ("pausiert", "en pause", "paused"),
    "keen Neistart, alles zréckgesat": (
        "kein Neustart, alles zurückgesetzt", "pas de redémarrage, tout est rétabli",
        "no reboot, everything restored"),
    "keen Neistart, Zrécksetzen gescheitert": (
        "kein Neustart, Zurücksetzen fehlgeschlagen", "pas de redémarrage, échec du rétablissement",
        "no reboot, restore failed"),
    "Node nei gestart, mee gebonne Servicer net ok": (
        "Node neu gestartet, aber an den Node gebundene Dienste nicht ok", "nœud redémarré, mais services épinglés pas ok",
        "node rebooted, but services pinned to the node not ok"),
    "bleift am Maintenance": (
        "bleibt im Wartungsmodus", "reste en mode maintenance",
        "stays in maintenance mode"),
    "Node erëm do, mee Cluster/PVE-Servicer net ok": ("Node wieder da, aber Cluster/PVE-Dienste nicht ok",
                                                      "nœud revenu, mais cluster/services PVE pas ok",
                                                      "node is back, but cluster/PVE services not ok"),
    "Servicer sinn op aneren Noden": ("Dienste sind auf anderen Nodes", "les services sont sur d'autres nœuds",
                                      "services are on other nodes"),
    "Maintenance aus, mee net all HA-Servicer erëm gestart": (
        "Wartungsmodus aus, aber nicht alle HA-Dienste wieder gestartet", "mode maintenance désactivé, mais tous les services HA n'ont pas redémarré",
        "maintenance mode off, but not all HA services started again"),
    "PVE-Servicer net all aktiv": ("nicht alle PVE-Dienste aktiv", "services PVE pas tous actifs",
                                   "not all PVE services active"),
    "PVE-Servicer": ("PVE-Dienste", "services PVE", "PVE services"),
    "keen PVE-Node äntwert": ("kein PVE-Node antwortet", "aucun nœud PVE ne répond", "no PVE node answers"),
    "Zoustand net liesbar": ("Zustand nicht lesbar", "état illisible", "state not readable"),
    "ass no 15 Min. nach net fäerdeg – keen Neistart": (
        "ist nach 15 Min. noch nicht fertig – kein Neustart", "pas terminé après 15 min – pas de redémarrage",
        "not finished after 15 min – no reboot"),
    "Neistart um Enn vun der Nuecht": (
        "Neustart am Ende der Nacht", "redémarrage à la fin de la nuit",
        "reboot at the end of the night"),
    "no 30 Min. nach net erëm do": ("nach 30 Min. noch nicht wieder da", "pas revenu après 30 min",
                                    "not back after 30 min"),
    "al Versioun läit op": ("alte Version liegt auf", "ancienne version dans", "old version is in"),
    "erëm do": ("wieder da", "de retour", "back"),
    "net erëm do": (
        "nicht wieder da", "pas de retour",
        "not back"),
    "Versioun": ("Version", "version", "version"),
    "amplaz": ("statt", "au lieu de", "instead of"),
    "Neistart ass net geschitt": (
        "Neustart ist nicht erfolgt", "le redémarrage n'a pas eu lieu",
        "the reboot did not happen"),
    "Update ass um Stick, Neistart mat der Hand": (
        "Update ist auf dem Stick, Neustart von Hand", "mise à jour sur la clé USB, redémarrage à la main",
        "update is on the USB stick, reboot by hand"),
    # backup
    "gescheitert": ("fehlgeschlagen", "échoué", "failed"),
    "Quell": ("Quelle", "source", "source"),
    "ass eidel": ("ist leer", "est vide", "is empty"),
    "Appdata ze grouss fir de Backup": ("Appdata zu groß für das Backup", "appdata trop volumineux pour la sauvegarde",
                                        "appdata too large for the backup"),
    "kann net an de RustFS geséchert ginn (et hänkt selwer drun)": (
        "kann nicht in RustFS gesichert werden (es hängt selbst davon ab)",
        "ne peut pas être sauvegardé dans RustFS (il en dépend lui-même)",
        "cannot be backed up to RustFS (it depends on it itself)"),
    "keen Backup fir": ("kein Backup für", "pas de sauvegarde pour", "no backup for"),
    "keng Pfade": ("keine Pfade", "aucun chemin", "no paths"),
    "stëmmt net": ("stimmt nicht", "ne correspond pas", "does not match"),
    "Dateien ok": ("Dateien ok", "fichiers ok", "files ok"),
    "Keng tar-Dateien am Backup.": ("Keine tar-Dateien im Backup.", "Aucun fichier tar dans la sauvegarde.",
                                    "No tar files in the backup."),
    # scan
    "Image ze grouss fir de Scan": ("Image zu groß für den Scan", "image trop volumineuse pour le scan",
                                    "image too large to scan"),
    "Container mat enger Image-ID gestart, keen Tag": ("Container mit einer Image-ID gestartet, kein Tag",
                                                       "conteneur démarré avec un ID d'image, pas de tag",
                                                       "container started with an image ID, no tag"),
    "net am Gaang": ("läuft nicht", "arrêté", "not running"),
    "kee Zougang": ("kein Zugang", "pas d'accès", "no access"),
    # usual words in the notes of the settings (VMs that are not checked)
    "nach keen SSH-Zougang": ("noch kein SSH-Zugang", "pas encore d'accès SSH", "no SSH access yet"),
    "Host-Schlëssel/Passwuert feelt": ("Host-Schlüssel/Passwort fehlt", "clé d'hôte/mot de passe manquant",
                                       "host key/password is missing"),
    "Schlëssel feelt": ("Schlüssel fehlt", "clé manquante", "key is missing"),
    "refuséiert": ("abgelehnt", "refusé", "refused"),
    "net ënnerstëtzt": ("nicht unterstützt", "non pris en charge", "not supported"),
    "mécht seng Updates selwer": ("macht seine Updates selbst", "fait ses mises à jour lui-même",
                                  "does its own updates"),
    "Samschdeg": ("Samstag", "samedi", "Saturday"),
    # history
    "verschafft bis": ("verschoben bis", "reporté au", "snoozed until"),
    "Feeler": ("Fehler", "erreur", "error"),
}
_PHRASE = re.compile(r"(?<!\w)(?:" + "|".join(re.escape(p) for p in sorted(PHRASES, key=len, reverse=True)) + r")(?!\w)")


def engine_text(text, lang):
    n = {"de": 0, "fr": 1, "en": 2}[lang]
    return _PHRASE.sub(lambda m: PHRASES[m.group(0)][n], text)


# fields of the API answers that carry engine texts; big lists without any are passed through untouched
FIELDS = {"what", "manual", "night_note", "why", "error", "stopped", "step", "scan_error", "registry_error", "dependents"}
SKIP = {"vulns", "top", "packages", "upgradable"}


def localize(obj, lang):
    """Copy of an API answer with its engine texts translated (the input may be a shared cache: never changed)."""
    if lang == "lb" or lang not in LANGS:
        return obj
    if isinstance(obj, list):
        return [localize(x, lang) for x in obj]
    if not isinstance(obj, dict):
        return obj
    out = {}
    for k, v in obj.items():
        if k in SKIP:
            out[k] = v
        elif k in FIELDS and isinstance(v, str):
            out[k] = tr(v, lang)
        elif k in FIELDS and isinstance(v, list):
            out[k] = [tr(x, lang) if isinstance(x, str) else localize(x, lang) for x in v]
        else:
            out[k] = localize(v, lang)
    return out
