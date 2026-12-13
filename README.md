# csvtrap

Le numéro `+237612345678` part dans l'export. Excel en fait une formule. Le `+` disparaît, ou pire : une cellule `=HYPERLINK(...)` s'ouvre chez le comptable.

`csvtrap` neutralise l'injection CSV (OWASP) avant l'ouverture dans Excel. Un seul fichier PHP, aucune dépendance, rien n'est envoyé sur le réseau.

The phone number in a CSV export starts with `+`. Excel treats that as a formula. So does `=`, `@`, a leading tab, or a minus that is not a real amount. One PHP file, zero dependencies, fully offline.

```
nom;telephone;montant;note
Amina;+237612345678;-1500;ras
Compta;0023769999999;-1+2;"=HYPERLINK(""https://example.com"")"
```

devient / becomes :

```
nom;telephone;montant;note
Amina;'+237612345678;-1500;ras
Compta;0023769999999;'-1+2;"'=HYPERLINK(""https://example.com"")"
```

Dans Excel, l'apostrophe ne s'affiche pas : on voit `+237…`, et la formule ne part pas. Le montant `-1500` reste un nombre. Le `00237…` n'est pas réécrit.

In Excel the leading apostrophe is hidden, so the phone number still reads `+237…` and the formula does not run. `-1500` stays a number. Leading zeros are left alone.

## Essai en 30 secondes

```bash
php csvtrap.php --self-test
php csvtrap.php examples/clients.csv
php csvtrap.php examples/clients.csv --stdout
php csvtrap.php examples/clients.csv --apply
```

Sans `--apply`, rien n'est modifié. Le code de sortie `1` veut dire « il y a des cellules dangereuses » (pratique en CI). `--apply` réécrit le fichier et garde l'original dans `*.csvtrap.bak`. La sauvegarde n'est jamais écrasée.

Without `--apply` nothing is written. Exit code `1` means a dry-run found dangerous cells. `--apply` rewrites the file and keeps `*.csvtrap.bak`.

Le séparateur est détecté (`,` `;` ou tabulation). Un export Excel français en point-virgule passe tel quel.

```bash
php csvtrap.php --stdin < export.csv > export.safe.csv
php csvtrap.php --dir ./exports --ext csv,txt
php csvtrap.php --json examples/clients.csv
```

## Depuis PHP / from PHP

```php
require 'src/csvtrap.php';

$result = csvtrap_fix(file_get_contents('clients.csv'));
if ($result['changed']) {
    file_put_contents('clients.csv', $result['output']);
}
```

`findings` donne la ligne, la colonne, l'en-tête et la raison (`plus`, `equals`, `minus`, `at`, `tab`, `cr`), jamais un fichier envoyé ailleurs.

## Ce qui est neutralisé

| Cellule | Traitement |
| --- | --- |
| `+237…`, `+1+1` | apostrophe, le `+` reste visible dans Excel |
| `=1+1`, `=HYPERLINK(...)`, `@SUM(A1)` | apostrophe |
| tab ou retour chariot en tête | apostrophe |
| espace puis `=` | apostrophe (Excel ignore parfois l'espace) |
| `-1500`, `-12,50`, `-1.234,56` | inchangé, c'est un montant |
| `-1+2`, `-cmd` | apostrophe |
| `total=1+1`, `Yaoundé`, `00237…` | inchangé |

Les autres cellules sont recopiées octet pour octet, y compris les guillemets, les retours à la ligne dans un champ, le BOM UTF-8 et le `\r\n`.

## Limites

- Les fichiers de plus de 32 Mo, et ceux qui contiennent un octet NUL, sont ignorés.
- L'apostrophe est le correctif OWASP pour Excel. Google Sheets et certaines versions de LibreOffice peuvent l'afficher. La cellule ne s'exécute plus, c'est le contrat.
- Un montant négatif au format exotique (deux séparateurs mélangés hors `1.234,56` / `1,234.56`) est protégé comme du texte plutôt que laissé exécutable.
- Ce n'est pas un antivirus. Une formule déjà calculée dans un vrai `.xlsx` n'est pas un CSV : cet outil ne l'ouvre pas.
- `--apply` refuse de parcourir `/`.

## Pourquoi c'est un outil, pas une blague

OWASP appelle ça le CSV injection : le nom saisi par un utilisateur, le téléphone international, ou une note collée depuis un mail deviennent une formule le jour où quelqu'un ouvre l'export. Le script ne lance rien. Il préfixe, il laisse les vrais montants négatifs tranquilles, et `php csvtrap.php --self-test` rejoue ces cas.

## Tests

```bash
php tests/run.php
```

PHP 8.1+. Aucune extension requise.
