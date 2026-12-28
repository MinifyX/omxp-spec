# OMXP-Spec: Was beim Massenversand, bei Newslettern, Spam und Betrug noch durchgeht

## Kurzes Fazit

Bekannte Kontakte schützt OMXP schon gut. Fremde landen in der Anfrage-Box und kommen nie ungefragt in den Posteingang. Die Bremsen für Fremde zählen aber pro genauer Domain und pro Empfänger. Wer viele Subdomains nutzt oder jedem nur eine Nachricht schickt, kommt deshalb fast kostenlos an allen Limits vorbei. Das größte Loch ist diese Rotation über Subdomains. Dazu kommt die Code-Überholspur, über die Phishing von Fremden sofort mit Push im Posteingang landet. Alle Gegenmittel unten kann dein eigener Server bzw. Client allein durchsetzen, wenn nichts anderes dabeisteht.

---

## Massenversand

**1. Jede Subdomain ist eine frische Identität** (hoch)
- **Wie:** Ein Spammer kauft eine Domain für etwa 10 €/Jahr und legt per Skript tausende Subdomains mit eigener Policy an, oder tausende „Tenants“ (Kundenkonten bei einem Anbieter) unter einem eigenen „Operator“. Jede startet mit sauberem Ruf und vollem Tageskontingent.
- **Heute:** Ruf und Limits gelten pro genauer Domain (01 §6.1, 02 §2), und 01 §3.6 schreibt sogar „Ruf pro Tenant“ vor. Die Organisationsdomain kommt nur bei der Origin-Bindung vor (03 §3). Origin-Bindung heißt: Ein Code gilt nur für die Website, die ihn ausgestellt hat.
- **Gegenmittel:** Für Absender, die beim Empfänger neu sind (weniger als 30 Tage gesehen oder noch keine angenommene Nachricht), wird zusätzlich gezählt:
  - pro registrierbarer Domain (laut Public Suffix List, PSL; das ist die Liste, die schon DMARC nutzt),
  - pro liefernder Domain bzw. Operator,
  - billiger Zusatz: pro Schlüssel, der in mehreren Policies vorkommt.

  Es gilt immer der schlechtere Topf. Das gehört als RECOMMENDED in 01 §6.1 und 02 §2 (unknownSender, Code-Limit, PoW-Auslöser). In 01 §3.6 ergänzen: „…erst wenn etabliert, neue Tenants teilen das Budget des Operators“.
- **Haken:** Hoster, die Kunden Subdomains geben, müssen auf der PSL stehen, sonst teilen sich ihre Kunden einen Topf. Ein Hoster mit Spam-Kunden bremst so auch seine neuen ehrlichen Kunden. Das ist gewollt. Selbsthoster mit eigener Domain merken nichts.
- [allein durchsetzbar]. Das ist die Grundlage für fast alle anderen Fixes.

**2. Gekaufte Adresslisten erreichen jede Anfrage-Box** (hoch)
- **Wie:** Jemand schickt jedem Adressaten aus einer gekauften Liste genau eine korrekt als `bulk` markierte Mail. Jede landet 30 Tage lang mit Betreff und Vorschau in der Anfrage-Box. Eine Einwilligung prüft niemand.
- **Heute:** 04 §1.2 (Anfrage-Box), 02 §2 und 04 §1.4 (Limits pro Empfänger). `list.consent` steht nur in der Roadmap.
- **Gegenmittel:** `bulk` von Listen, die der Nutzer nicht bestätigt hat, kommt nicht in die normale Anfrage-Box. Sie landet in einem eigenen, eingeklappten Bereich „Unangeforderte Massenmail“ ohne Push und ohne Vorschau, der nicht gegen das Anfrage-Kontingent zählt. Dort gibt es die Knöpfe „Abonnieren“ und „Blockieren“. Ein Token ist nicht nötig, weil der eigene Server seine Abos schon kennt (05 §4). Den PoW anzuheben bringt nichts.
- **Haken:** Echte Newsletter brauchen einmal „Abonnieren“. Über die SMTP-Bridge ändert sich nichts.
- [allein durchsetzbar]

**3. Transparenz-Logs kosten Wegwerf-Domains nichts** (mittel)
- **Wie:** Eine Wegwerf-Domain bekommt ohne Log-Nachweis nur die Warnung `not-log-confirmed` und wird trotzdem zugestellt. Wer doch loggt, flutet die Logs mit tausenden Subdomain-Einträgen.
- **Heute:** 12 §5: Ohne Nachweis gibt es nur keine „verifizierten Effekte“ und kein Autofill (03 §5). 12 §9.2: Logs drosseln pro Domain, das ist nur eine Gefälligkeit.
- **Gegenmittel:**
  - (a) `not-log-confirmed` wird als Ruf-Malus gewertet: strengere Limits für Fremde und keine Code-Überholspur (01 §6.1 / 04 §1).
  - (b) Logs drosseln pro registrierbarer Domain (12 §9.2).
  - Ein Feld „logged since“ in der Policy weglassen. Die eigene „zuerst gesehen“-Zeit des Empfängers reicht.
- **Haken:** Ganz neue, ehrliche Domains werden anfangs strenger behandelt, wie heute bei SMTP.
- (a) [allein durchsetzbar], (b) [braucht Mitspielen anderer], nämlich der Log-Betreiber.

**4. Abruf-Budget pro /64 lässt sich mit IPv6 vervielfachen** (mittel)
- **Wie:** Jede neue Absender-Domain zwingt den Empfänger, ihre Policy abzurufen. Das Budget dafür gilt pro /64-Netz (das kleinste übliche IPv6-Netz). Ein günstiger Server hat oft ein /48 und damit 65.536 solcher Budgets. Mit absichtlich langsamen Antworten blockiert der Angreifer die Abruf-Worker des Empfängers, und ehrliche Erstkontakte warten.
- **Heute:** 01 §2.5 (pro /64 bzw. /24, 10 s Timeout), 07 (offene Zustellungen pro Domain).
- **Gegenmittel:** In 01 §2.5 zusätzlich ein Budget pro /48 (IPv6) bzw. /16 (IPv4) und eine Obergrenze für gleichzeitige Abrufe von Domains, die noch nicht gepinnt sind. Darüber antwortet der Empfänger mit `deferred`. Ein Budget pro Netzbetreiber (ASN) nur als MAY.
- **Haken:** Große Clouds und CGNAT teilen sich gröbere Budgets (CGNAT: viele Kunden hinter einer IP des Providers). Ehrliche neue Domains warten unter Last ein paar Minuten.
- [allein durchsetzbar]

**5. Rendezvous-Helfer: 8 Annahme-Slots lassen sich belegen** (niedrig)
- **Wie:** Ein Empfänger hinter CGNAT, z. B. ein Selbsthoster zu Hause, hat beim Helfer nur 8 offene Annahme-Streams. Rotierende Domains halten sie mit tröpfelnden Daten belegt. `block` wirkt nur pro Domain.
- **Heute:** 10 §4.5 (Limits pro Sender-Domain, Leerlauf 30 s, höchstens 10 min).
- **Gegenmittel:** Der Empfänger schließt einen Stream, wenn nach wenigen Sekunden kein Envelope kommt oder die Domain neu und über ihrem Budget ist. Er hält Slots für gepinnte Domains frei. Zusätzlich optional `block` mit `{"from": "*unpinned"}`, damit der Helfer schon vorher filtert.
- **Haken:** Neue Erstkontakte werden während eines Angriffs verzögert.
- [allein durchsetzbar]. `*unpinned` [braucht Mitspielen anderer], nämlich der Helfer.

---

## Newsletter

**6. Werbung als `transactional`/`notification` getarnt, ohne Abmeldeweg** (hoch)
*(drei Funde zusammengelegt)*
- **Wie:** Ein Shop, den der Nutzer kennt, schickt Werbung als `transactional` oder `notification` und ohne `list`. Ohne `list` gibt es nichts zum Abmelden. Dem Nutzer bleibt nur das Blockieren, und dann fehlen ihm auch die echten Bestell- und Passwort-Mails.
- **Heute:** 01 §5.7 nennt eine falsche Klasse Missbrauch, aber nur für den Fall „bulk als personal“, und sagt nicht, wie man ihn erkennt. `list` ist dort nur MAY (04 §2.1). Die Abmeldung braucht `list.id` (04 §2.2).
- **Gegenmittel:**
  - Clients bieten bei jeder Nachricht außer `personal` und `verification` „Abbestellen/Stummschalten“ an. Ohne `list` setzt der Server das pro (Absenderadresse, Klasse) durch: `notification` und `bulk` von dort werden abgelehnt oder aussortiert. `transactional` kommt nur noch durch, wenn es ein 08-Objekt trägt (order, invoice, shipment …) oder auf eine Mail des Nutzers antwortet (`inReplyTo`).
  - 01 §5.7 um „Werbung als transactional/notification“ ergänzen. Eine Beschwerde gegen `transactional` ohne Objekt zählt als Verdacht.
  - In 04 §2.4 `rcpt` auch ohne `list` erlauben, wenn die Klasse nicht `personal` ist. Dann können ehrliche Absender den Nutzer austragen.
  - Gleiche Mail-Texte über viele eigene Nutzer zu zählen, nur als MAY-Hinweis.
- **Haken:** Kleine Shops mit reinen Text-Bestätigungen landen nach so einer Regel im Werbe-Ordner, aber nur bei dem Nutzer, der sie gesetzt hat. Wer `notification` stummschaltet, sieht unter Umständen auch echte Warnungen nicht mehr. Der Client muss das deutlich anzeigen.
- [allein durchsetzbar]

**7. Eine bekannte Adresse deckt jeden Newsletter ab, Abmelden lässt sich umgehen** (hoch)
- **Wie:** Der Nutzer nimmt die Bestellbestätigung von shop@ an. Ab dann gilt die Adresse für jede Klasse und jede Liste als bekannt, und Werbung kommt ohne Opt-in. Meldet er sich von Liste A ab, kommt dieselbe Werbung unter Liste B.
- **Heute:** 04 §1.1 (bekannt pro Adresse), 04 §2.2 („neue Liste startet unbekannt“). Die beiden Stellen widersprechen sich.
- **Gegenmittel:** Für `class bulk` zählt nur ein bestätigtes Abo pro (Autor-Domain, list.id) oder eine Domain-Allowlist. `transactional` und `notification` mit `list` sind davon ausgenommen. Nach einer Abmeldung bietet der Client „keine Massenmails mehr von dieser Domain“ an, und der Server lehnt dann jede `bulk`-Mail dieser Domain ab. 04 §2.2 entsprechend korrigieren.
- **Haken:** Gewollte Newsletter brauchen einmal „Abo bestätigen“.
- [allein durchsetzbar]

**8. „Beobachtete Bestätigung“ ist nicht definiert, eine Abmeldung hat kein Ende** (mittel)
- **Wie:** Ein Link-Scanner ruft den Bestätigungslink automatisch auf, oder beim Bestellen ist ein Häkchen schon gesetzt. Schon zählt die Liste als bestätigt und kann eine frühere Abmeldung still aufheben.
- **Heute:** 04 §1.1 „a confirmation the recipient's server observed“. 04 §2.2 sagt nicht, wie lange eine Abmeldung gilt.
- **Gegenmittel:** „…observed“ in 04 §1.1 streichen. Bekannt wird eine Liste nur über `Contact/confirmSubscription`, also einen Klick im Client. In 04 §2.2 ergänzen: Die Abmeldung gilt, bis der Nutzer dieselbe Liste im Client wieder abonniert. Linkaufrufe und Mails des Absenders heben sie nie auf.
- **Haken:** Ein Double-Opt-in über ein Webformular braucht zusätzlich den Klick im Client.
- [allein durchsetzbar]

**9. Verschlüsselte Mail versteckt Klasse und Liste vor dem Server** (mittel)
*(zwei Funde zusammengelegt)*
- **Wie:** Bekannte Absender, bestätigte Listenadressen und jede Adresse einer Domain auf der Allowlist bekommen Schlüssel. Sie können Werbung im Geräte-Modus versiegelt schicken. Der Server sieht dann weder `class` noch `list.id` und kann die Abmeldung nicht durchsetzen.
- **Heute:** 13 §4.5 (Schlüssel für Bekannte inklusive Listen und Allowlists), 13 §5.3/§5.7 (Server sieht keine Klasse), 04 §2.2 (setzt Sichtbarkeit voraus).
- **Gegenmittel:**
  - (a) Eine Abmeldung beendet die Bekanntschaft über diese Liste. Das Verzeichnis gibt dann keine Schlüssel mehr heraus, und weitere Mails laufen wieder unverschlüsselt durch die Filter.
  - (b) Domain-Allowlists gelten für die Zustellung, geben aber keine Schlüssel. Verschlüsselte Listen gibt es nur als MLS-Gruppe (13 §6.7).
  - (c) Eine HPKE-versiegelte Nachricht mit `class bulk` oder `list` ist ungültig. HPKE ist die Einzel-Verschlüsselung an einen Empfänger.
  - (d) In 04 §2.2 und 07 nachtragen: Im Geräte-Modus prüft der Client nach dem Entschlüsseln die Abmeldeliste.
- **Haken:** Firmen auf einer Allowlist schreiben bis zur ersten Antwort unverschlüsselt.
- [allein durchsetzbar]

**10. `bulk` + `mandatory` als nicht abbestellbare Werbung** (mittel)
- **Wie:** Werbung wird als Pflichtmitteilung (`list.kind mandatory`) markiert und bekommt keinen Abmeldeweg.
- **Heute:** 04 §2.1 erlaubt das. Der Empfänger „MAY treat them with suspicion“.
- **Gegenmittel:** Die Kombination erlaubt lassen, denn echte AGB-Mails an alle sind `bulk`. Für jede `list.id` gibt es eine lokale Stummschaltung (derselbe Mechanismus wie Nr. 6). Bei `mandatory` wird nicht abgelehnt, sondern still und gesammelt zugestellt.
- **Haken:** Echte Pflichthinweise kann der Nutzer leiser stellen, verloren geht nichts.
- [allein durchsetzbar]

---

## Spam

**11. Eine neue Domain darf am ersten Tag unbegrenzt viele Fremde anschreiben** (hoch)
- **Wie:** Eine Nachricht an jeden von 1 Mio. Nutzern eines Anbieters reißt kein Limit, weil alle pro Empfänger zählen. Der Proof of Work (PoW, eine Rechenaufgabe als „Porto“) ist auf 24 Bit gedeckelt. Auf einer Grafikkarte sind das Millisekunden pro Mail.
- **Heute:** 02 §2, 04 §1.3 (PoW höchstens 24 Bit), 04 §1.4 (Limits pro Empfänger). 01 §6.1 nennt „deliveries per hour“ ohne Richtwert.
- **Gegenmittel:** Ein Richtwert in 01 §6.1: Eine neue Absender-Identität (gezählt wie in Nr. 1) erreicht höchstens etwa 20 verschiedene unbekannte Empfänger pro Tag. Das Budget wächst mit Annahmen und Antworten. Darüber antwortet der Empfänger mit `deferred` und immer längerem `retryAfter`. Die Wire bleibt unverändert. Zum PoW in 04 §1.3 ehrlich vermerken, dass er nur Gelegenheitsversender bremst. Kein speicherintensiver PoW.
- **Haken:** Neue ehrliche Absender mit vielen Erstkontakten werden in den ersten Tagen verzögert, aber nicht abgewiesen. Das betrifft z. B. eine Vereinsgründung oder einen Shop-Start. Wirkt nur zusammen mit Nr. 1.
- [allein durchsetzbar]

**12. Spam füllt das Anfrage-Kontingent, echte Erstkontakte werden eingeklappt** (mittel)
- **Wie:** Über 50 Spam-Mails am Tag an eine Person sorgen dafür, dass jede echte Anfrage still eingeklappt wird. Das trifft z. B. eine Bewerbung oder einen Brief vom Amt. So lassen sich gezielt Anfragen an eine Chefin oder einen Journalisten verstecken.
- **Heute:** 04 §1.4 (Kappung nach Reihenfolge, Bekannte nie betroffen).
- **Gegenmittel:** Ein Satz in 04 §1.4: Über dem Limit wird zuerst das Schlechteste eingeklappt, nicht das Neueste. Schlecht heißt `smtp-unauthenticated`, `not-log-confirmed`, junge Organisationsdomain oder `bulk` ohne Abo. Diese Einträge zählen gegen ein eigenes Kontingent. Eine Antwort auf eine echte eigene Mail oder ein bekannter Kontakt in to/cc heben die Priorität.
- **Haken:** Etwas mehr Sortierlogik im Client.
- [allein durchsetzbar]

**13. Abmelden und Beschweren verraten dem Listenhändler: „Hier liest ein Mensch“** (mittel)
- **Wie:** Ein Nutzer klickt in der Anfrage-Box „Abmelden“ oder „Spam“. Sein Server schickt dann eine signierte Anfrage an einen Absender, den er nie kannte. Das wertet die gekaufte Liste auf.
- **Heute:** 04 §2.2/§2.4 schützen nur gegen gefälschte Abmeldungen. Lesebestätigungen sind sauber gelöst (01 §4.6.1).
- **Gegenmittel:** An Absender, die beim Klick unbekannt sind, geht weder `/unsubscribe` noch `/complaints`. Der Server blockiert nur lokal.
- **Haken:** Seriöse Erstkontakt-Absender erfahren von der Abmeldung nur über den Ablehnungsgrund.
- [allein durchsetzbar]

**14. Adresslisten säubern per Rotation** (niedrig)
- **Wie:** `unknown-recipient` verrät, ob eine Adresse existiert. Die Drossel dagegen gilt pro liefernder Domain und lässt sich daher rotieren.
- **Heute:** 07 „Recipient enumeration“, 02 §4.
- **Gegenmittel:** Die bestehende Regel auf die Töpfe aus Nr. 1 umstellen. Ab vielen Proben pro Topf heißt es Annehmen-und-Verwerfen, mit stabiler Fake-`epoch` pro (Topf, Adresse). Keine pauschal gleiche Antwort für alle neuen Absender.
- **Haken:** Kaum einer.
- [allein durchsetzbar]

---

## Scam

**15. Die Code-Überholspur bringt Phishing mit Push in den Posteingang** (hoch)
*(drei Funde zusammengelegt)*
- **Wie:** Ein Betrüger mit einer Doppelgänger-Domain (Tippfehler im Banknamen) schickt `class verification` mit freiem Text und Link: „Konto gesperrt, hier bestätigen“. Die Origin-Bindung erfüllt er für seine eigene Domain trivial. Die Mail umgeht die Anfrage-Box und kommt mit Push.
- **Heute:** 03 §4 (nur kleine, „inerte“ Mails; 10 pro Empfänger und Domain pro Stunde, 30 pro Empfänger pro Stunde). HTML ohne Remote-Inhalte und Links sind erlaubt. `not-log-confirmed` ist nur vom Autofill ausgeschlossen (03 §5).
- **Gegenmittel:** In 03 §4 die Ausnahme für Unbekannte enger fassen:
  - nur `kind otp` als reines text/plain, kein HTML,
  - `kind link` von Unbekannten geht in die Anfrage-Box,
  - im Body ist nichts klickbar; klickbar ist nur der strukturierte Code bzw. Link, mit sichtbarem Origin,
  - keine Überholspur bei `not-log-confirmed`,
  - höchstens 3–5 pro Stunde pro Empfänger und Domain,
  - zusätzlich ein Budget pro Domain über alle eigenen Nutzer, etwa 100 verschiedene Empfänger pro Stunde für Domains ohne bestehende Beziehung.
- **Haken:** Magic-Links neuer Dienste landen in der Anfrage-Box und sind einen Klick weiter weg. Schön gestaltete Code-Mails verlieren bei neuen Nutzern ihr Layout. Das Budget pro Domain muss so hoch sein, dass große Login-Dienste nicht ausgebremst werden.
- [allein durchsetzbar]

**16. Drop-Catching: Wer eine abgelaufene Domain neu registriert, erbt alle Beziehungen** (hoch)
- **Wie:** Eine Lieferanten-Domain läuft aus, ein Betrüger registriert sie neu und veröffentlicht neue Schlüssel. Nach Ablauf des Pins wird das akzeptiert, und die Epoche ist wieder 1. Der Betrüger gilt überall als bekannter Kontakt, auch mit Sicherheitswarnungen und Rechnungen.
- **Heute:** 01 §3.4 (nach Ablauf gilt wieder Erstkontakt), 01 §5.6.1 (Epochen nur innerhalb einer ehrlichen Domain), 08 §5.2 (IBAN-Warnung nur bei Rechnungsobjekten).
- **Gegenmittel:** Der Server merkt sich die zuletzt akzeptierten Schlüssel einer Domain (kid + pub + Datum), auch nach Ablauf des Pins. Eine Kette besteht nur, wenn ein aktiver neuer Schlüssel dabei ist oder von einem alten per endorsement abstammt. Dass ein alter Schlüssel unter `retired` auftaucht, zählt nicht. Ohne Kette gilt eine neue Epoche für die ganze Domain, der Nutzer sieht einmal „Diese Domain hat möglicherweise einen neuen Inhaber“, und bis zur Bestätigung zählt sie als Fremder. Keine RDAP-Abfrage, denn die würde verraten, mit wem man schreibt.
- **Haken:** Eine Domain, die alle Schlüssel verloren hat, löst einmal die Rückfrage aus. Das ist selten und dann sogar richtig.
- [allein durchsetzbar]

**17. Rechnungsbetrug über das `invoice@`-Postfach** (hoch)
*(zwei Funde zusammengelegt)*
- **Wie:**
  - (a) Eine Doppelgänger-Domain schickt eine korrekt signierte Rechnung mit Namen und USt-ID des echten Lieferanten, aber ihrer eigenen IBAN.
  - (b) Massenhaft formal gültige Fake-Rechnungen (Branchenbuch, „Domainverlängerung“) an die Rechnungsadressen, die Firmen in ihrer Policy veröffentlichen.

  Beides nimmt `invoice@` direkt an.
- **Heute:** 08 §5.2 (IBAN-Vergleich nur innerhalb derselben Domain und USt-ID, sonst nur „erste Rechnung“). 09 §4 (Direktannahme). 04 §1.5 erkennt Domains wie „lieferant-rechnungen.example“ nicht.
- **Gegenmittel:**
  - In 08 §5.2 ein eigener Fall: USt-ID oder Name bekannt, Domain neu. Das gibt die stärkste Warnung `seller-domain-changed`, keine Direktannahme, die Rechnung geht in die Anfrage-Box.
  - In 09 §4: Direktannahme macht einen Absender nicht bekannt. Rechnungen eines neuen Rechnungsstellers werden erst nach einmaliger Freigabe durch einen Menschen exportiert oder von Agenten verarbeitet.
  - Der Hinweis „erste Rechnung“ wird als JMAP-Eigenschaft mitgegeben, damit Buchhaltungs-Importe ihn sehen.
- **Haken:** Ein echter Domainwechsel eines Lieferanten braucht eine einmalige Bestätigung, neue Lieferanten eine Freigabe. In Buchhaltungen ist das ohnehin üblich.
- [allein durchsetzbar]

**18. BEC: Ein gekapertes, bekanntes Lieferantenkonto ändert die Bankverbindung** (hoch)
- **Wie:** BEC (Business E-Mail Compromise) ist der teuerste Mail-Betrug. Das echte Konto ist gekapert und schreibt im laufenden Thread „neue Bankverbindung“ als Klartext oder PDF, oft mit `replyTo` auf eine fremde Domain. Weder Warnung noch IBAN-Prüfung greifen.
- **Heute:** 04 §1.5 warnt bei fremdem `replyTo` nur, wenn der Absender unbekannt ist. 08 §5.2 prüft die IBAN nur im Rechnungsobjekt.
- **Gegenmittel:** In 04 §1.5 „and the author is unknown“ streichen. Zusätzlich warnen, wenn sich `replyTo` im Thread ändert. IBAN-Erkennung in Text, PDF und XML als MAY per Musterabgleich, verglichen mit den bisher gesehenen IBANs dieser Domain. Zahlungskonten in der Policy (`invoice.payees`) auf später verschieben.
- **Haken:** Die IBAN-Erkennung in PDFs kann Fehlalarme geben.
- [allein durchsetzbar]

**19. Nutzer gewöhnen sich ans „Annehmen“, und Doppelgänger-Domains werden dauerhaft bekannt** (mittel)
- **Wie:** Echte Banken und Shops landen in der Anfrage-Box, weil man ihnen nie schreibt. „Annehmen“ wird Routine. Ein einziger Klick auf eine Doppelgänger-Domain gibt ihr den Posteingang und den festen Rahmen für Sicherheitswarnungen.
- **Heute:** 04 §1.5 vergleicht Domains auf Verwechslungsgefahr nur mit bekannten Kontakten (Unicode-Prüfung UTS #39). 08 §5.7 verlangt für den festen Rahmen nur „bekannt“.
- **Gegenmittel:**
  - (1) Neue Bekanntschaftsquelle „Konto“: Hat der Nutzer einen Code dieser Domain per Autofill auf genau diesem Origin benutzt, gilt sie als bekannt, ohne Klick.
  - (2) Verwechslungsprüfung auch gegen alle Domains bekannter Absender. Eine Markenliste nur optional und lokal austauschbar.
  - (3) Den festen Rahmen gibt es nur bei Konto, Kontakt, gesendeter Mail oder Admin-Allowlist, nicht nach bloßem Annehmen.
- **Haken:** Der Client muss sich lokal merken, wo Autofill genutzt wurde.
- [allein durchsetzbar]

**20. SMTP-Bridge: DMARC-pass nur über SPF macht Gefälschtes „bekannt“** (mittel)
- **Wie:** Viele alte Domains erlauben per SPF große Versanddienste wie M365. Jeder andere Kunde dort kann für sie senden. SPF besteht, DMARC besteht, und laut 06 §2.3 zählt die Mail als „bekannt“. Die gefälschte Mail der Hausverwaltung landet im Posteingang.
- **Heute:** 06 §2.1/§2.3. Den Marker „via SMTP“ darf der Client ausblenden. 03 §6.1 verlangt dagegen schon DKIM, die Spec ist hier also uneinheitlich.
- **Gegenmittel:** Als „bekannt“ zählt nur eine Mail mit ausgerichtetem DKIM oder DKIM2. Bei nur SPF geht sie in die Anfrage-Box mit dem Hinweis „nur per SPF geprüft“, und der Marker bleibt immer sichtbar. „via SMTP“ wird auch immer gezeigt, wenn der Kontakt vorher per OMXP schrieb.
- **Haken:** Alte Absender ohne DKIM (Router, Drucker, alte Selbsthoster) landen in der Anfrage-Box, bis der Nutzer sie annimmt.
- [allein durchsetzbar]

**21. Die Vorschau in der Anfrage-Box ist schon ein Betrugskanal** (mittel)
- **Wie:** „Paket hängt fest, 1,99 € zahlen unter …“ im Betreff oder in der Vorschau. Links und Telefonnummern sind klickbar, eventuell kommt sogar ein Push, und das alles ohne Annahme.
- **Heute:** 04 §1.2 (keine Blobs oder Remote-Inhalte, aber zu Links und Push steht nichts). Push wird erst ab der Kappung in 04 §1.4 unterdrückt.
- **Gegenmittel:** In 04 §1.2: In der Anfrage-Box sind Links, Telefonnummern und IBANs nicht klickbar. Kein Push, nur ein Abzeichen oder eine Zusammenfassung, ausgenommen die Code-Überholspur. Push lässt sich pro Postfach wieder einschalten (z. B. `jobs@`).
- **Haken:** Echte Erstkontakte sieht man später.
- [allein durchsetzbar]

**22. Agenten und Delegates mit Lesezugriff sehen Codes und Reset-Links** (mittel)
- **Wie:** Der Lese-Umfang `content-only` gilt als sichere Variante für KI-Agenten, enthält aber das `verification`-Feld. Per Prompt-Injection („leite die nächsten Codes weiter“) übernimmt ein Angreifer Drittkonten.
- **Heute:** 09 §3 nimmt Lesebestätigungen aus den Freigaben aus, Codes aber nicht.
- **Gegenmittel:** Ein Satz in 09 §3: Keine Lese-Freigabe enthält `verification`, außer der Nutzer gibt das ausdrücklich pro Origin frei. Sonst wird geschwärzt („Code von <origin>“). Weiterleiten oder Zitieren ist verboten. Ein Scan ausgehender Mails ist nicht nötig.
- **Haken:** Agenten, die Logins automatisieren, brauchen eine eigene Freigabe.
- [allein durchsetzbar]

**23. „Lesen Sie mir den Code vor“: Echtzeit-Phishing** (mittel, bringt wenig)
- **Wie:** Der Angreifer löst einen echten Code aus und bringt das Opfer über eine Proxy-Seite oder am Telefon dazu, ihn weiterzugeben.
- **Heute:** 03 §5 (Origin-Bindung schützt nur das Autofill), 03 §7 (Codes sind nicht stärker als Passkeys).
- **Gegenmittel:** Die Kopier-Aktion bleibt. Die Mitteilung zeigt immer Origin und Zweck. Bei login, reset-password und confirm-action steht dazu „Nur auf <origin> eingeben, niemals weitergeben, auch nicht am Telefon“, bei reset-password zusätzlich „Nicht angefordert? Ignorieren“.
- **Haken:** Keiner. Das ist eine grundsätzliche Grenze von Einmalcodes.
- [allein durchsetzbar]

---

## Empfohlene Reihenfolge

1. **Zählen pro registrierbarer Domain und Operator** (Nr. 1). Das ist die Grundlage, ohne sie lassen sich Nr. 11, 14 und 15 einfach rotieren.
2. **Code-Überholspur eng machen** (Nr. 15): nur Codes als reiner Text, Links in die Anfrage-Box, Budget pro Domain über alle eigenen Nutzer.
3. **Warm-up für neue Absender**, etwa 20 unbekannte Empfänger pro Tag, darüber `deferred` (Nr. 11).
4. **`bulk` nur mit Abo-Klick im Client** (Nr. 2, 7, 8): eigener Bereich „Unangeforderte Massenmail“, „observed“ streichen, die Abmeldung gilt dauerhaft.
5. **Abbestellen ohne `list` pro (Absender, Klasse)** (Nr. 6, 10).
6. **Schutz vor Drop-Catching über die Schlüsselkette** (Nr. 16).
7. **Rechnungs- und BEC-Warnungen**: `replyTo`-Warnung auch bei Bekannten, `seller-domain-changed`, Freigabe für neue Rechnungssteller (Nr. 17, 18).
8. **SPF allein reicht nicht für „bekannt“** (Nr. 20).

**Entscheidungen, die du treffen musst:**
- Sollen Magic-Links von Diensten, die du noch nicht kennst, in der Anfrage-Box landen? Das kostet einen Klick mehr.
- Passt etwa 20 neue Empfänger pro Tag als Startwert für neue Absender, und etwa 100 pro Stunde für das Code-Budget pro Domain?
- Ist es für dich in Ordnung, dass Kunden eines Hosters, der nicht auf der Public Suffix List steht, sich anfangs einen Ruf-Topf teilen?
- Soll „Abbestellen“ ohne `list` Mails **ablehnen** oder nur **aussortieren bzw. sammeln**? Die Gegenprüfungen sind sich hier nicht einig.
- Sollen Firmen auf einer Domain-Allowlist keine Schlüssel mehr bekommen? Das bedeutet etwas weniger Ende-zu-Ende-Verschlüsselung, dafür lässt sich die Abmeldung durchsetzen.
- Soll in 04 §1.3 offen stehen, dass der Proof of Work nur Gelegenheitsversender bremst, statt ihn zu verschärfen?
- Sollen Mails von alten Domains, die nur per SPF geprüft sind, auch bei Kontakten wieder in die Anfrage-Box gehen?

Ich habe nur die gelieferten Funde zusammengefasst und die §-Angaben nicht noch einmal mit der Spec abgeglichen. Mit Nr. 1 wird jeder Spam-Ruf auch auf andere Subdomains derselben Domain übertragen, die nicht auf der Public Suffix List stehen.