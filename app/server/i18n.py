"""Server texts in the language of the web page (Accept-Language: lb | de | fr | en).

The Luxembourgish text is the key. Texts with values are built with msg("{n} Ziler", n=3): the result is a
normal str (Luxembourgish, so logs, the audit and the chat reports stay as they were) that also
remembers its template, so tr() can translate it for one request. Values that are themselves texts are
translated too. Unknown texts and lb pass through unchanged.
"""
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
    return T.get(text, {}).get(lang, text)


# key (lb) -> {de, fr, en}
T = {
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
    "D'Lëscht huet sech geännert. Kuck nach eng Kéier.": {
        "de": "Die Liste hat sich geändert. Schau noch einmal.", "fr": "La liste a changé. Vérifie à nouveau.",
        "en": "The list has changed. Please check again."},
    "{n} Updates: {what}.": {"de": "{n} Updates: {what}.", "fr": "{n} mises à jour : {what}.",
                             "en": "{n} updates: {what}."},
    " {n} hu sech geännert a goufen net matgeholl.": {
        "de": " {n} haben sich geändert und wurden nicht übernommen.",
        "fr": " {n} ont changé et n'ont pas été prises en compte.",
        "en": " {n} had changed and were left out."},
    "elo maachen": {"de": "jetzt ausführen", "fr": "maintenant", "en": "now"},
    "fir d'Nuecht": {"de": "für die Nacht", "fr": "pour la nuit", "en": "for tonight"},
    "net maachen": {"de": "nicht ausführen", "fr": "ne pas faire", "en": "not doing"},
    "zréck op op": {"de": "wieder offen", "fr": "de nouveau ouvertes", "en": "back to open"},
    "verschafft bis {until}": {"de": "verschoben bis {until}", "fr": "reportées au {until}", "en": "snoozed until {until}"},
    "RustFS: {e}": {"de": "RustFS: {e}", "fr": "RustFS : {e}", "en": "RustFS: {e}"},
    "Préiwung feelgeschloen: {e}": {"de": "Prüfung fehlgeschlagen: {e}", "fr": "Échec de la vérification : {e}",
                                    "en": "Check failed: {e}"},
    # --- settings validation
    "{what}: Zäit als HH:MM aginn.": {"de": "{what}: Zeit als HH:MM eingeben.", "fr": "{what} : heure au format HH:MM.",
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
    # field names used in the messages above
    "Scan": {"de": "Scan", "fr": "Scan", "en": "Scan"},
    "Nuecht-Laf": {"de": "Nachtlauf", "fr": "Exécution nocturne", "en": "Night run"},
    "Leschten Start": {"de": "Letzter Start", "fr": "Dernier démarrage", "en": "Last start"},
    "Leschten PVE-Start": {"de": "Letzter PVE-Start", "fr": "Dernier démarrage PVE", "en": "Last PVE start"},
    "Leschten Unraid-Start": {"de": "Letzter Unraid-Start", "fr": "Dernier démarrage Unraid", "en": "Last Unraid start"},
    "Stabil Zäit": {"de": "Stabilzeit", "fr": "Durée de stabilité", "en": "Stable time"},
    "Rollback-Deeg": {"de": "Rollback-Tage", "fr": "Jours de rollback", "en": "Rollback days"},
    "Rapport": {"de": "Bericht", "fr": "Rapport", "en": "Report"},
    "Sessioun": {"de": "Sitzung", "fr": "Session", "en": "Session"},
    # --- dashboard "Opgepasst"
    "Leschte Laf: {failed} Feeler, {rolledback} zréckgerullt": {
        "de": "Letzter Lauf: {failed} Fehler, {rolledback} zurückgerollt",
        "fr": "Dernière exécution : {failed} erreurs, {rolledback} annulées",
        "en": "Last run: {failed} failed, {rolledback} rolled back"},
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
