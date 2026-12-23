<?php

/**
 * Wartung > Wartungsseite (nur Admins): Texte je Sprache, Gestaltung, Antwort an Suchmaschinen, Backend-Meldung.
 * Felder: SettingsSections 'maint_page'; gerendert und gespeichert von pages/settings.php.
 */

use KLXM\Upkeep\Ui;

echo Ui::maintenanceHead('page');

$preview = '<a class="btn btn-default" target="_blank" rel="noopener" href="' . rex_url::backendPage('upkeep/maintenance/status', ['preview' => 1]) . '">'
    . '<i class="rex-icon fa fa-external-link" aria-hidden="true"></i> ' . rex_escape(rex_i18n::rawMsg('upkeep_maint_preview_page')) . '</a>';
echo '<div class="upk-page-tools">' . $preview . '</div>';

$upkeepEmbedSection = 'maint_page';
include rex_path::addon('upkeep', 'pages/settings.php');
