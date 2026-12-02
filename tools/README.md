# Quality tools

Development tools of the plugin, never packaged: same versions as GLPI 12.0.2 (`composer.lock`).
They run in the official GLPI images, so that PHPStan and Rector see the classes of the core, through
[scripts/quality.sh](../scripts/quality.sh). Only Docker is needed.

| Command | Effect |
| --- | --- |
| `make tools` | Installs the tools in `tools/vendor` (Composer image). |
| `make quality` | All the checks below, without changing any file (also run by the CI, job "Quality"). |
| `make cs-fix` | Applies PHP-CS-Fixer. |
| `make rector-fix` | Applies Rector. |

| Tool | Configuration | Scope |
| --- | --- | --- |
| PHP-CS-Fixer | [.php-cs-fixer.dist.php](../.php-cs-fixer.dist.php) | Rules of GLPI 12 with the PHP 8.2 migration set; `plugin/` with the tests. |
| Rector | [rector.php](../rector.php) | GLPI rules, dead code and PHP 8.2 sets on the plugin code. Rules that would remove the PHP version check, turn hook callables into closures or simplify security conditions are skipped. |
| PHPStan | [phpstan.neon.dist](../phpstan.neon.dist), [phpstan/glpi11.neon](phpstan/glpi11.neon), [phpstan/glpi12.neon](phpstan/glpi12.neon) | Level 8, once against GLPI 11 and once against GLPI 12; the implementations of the other version are read but not reported. [phpstan/bootstrap.php](phpstan/bootstrap.php) resolves the version-dependent parent class of the provider model. |
| twigcs | [src/GlpiTwigRuleset.php](src/GlpiTwigRuleset.php) | Twig coding standard of GLPI on `plugin/templates`. The syntax of each template is checked by PHPUnit (`TemplateRenderTest`) with the GLPI Twig environment. |

`GLPI11_VERSION` and `GLPI12_VERSION` select the images, as for the test stacks.
