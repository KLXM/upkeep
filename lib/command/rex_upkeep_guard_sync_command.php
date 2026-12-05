<?php

use KLXM\Upkeep\GuardSync;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Guard (Schutz für Software außerhalb von REDAXO): Ereignisse übernehmen und Abbild neu schreiben.
 */
class rex_upkeep_guard_sync_command extends rex_console_command
{
    protected function configure(): void
    {
        $this
            ->setName('upkeep:guard:sync')
            ->setDescription('Übernimmt Ereignisse des Guards (Software außerhalb von REDAXO) und schreibt dessen Abbild neu');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        if (!GuardSync::isActive()) {
            // Ein bestehendes Abbild auf „aus“ setzen, damit Fremdsoftware nichts mehr prüft
            GuardSync::export();
            $output->writeln('<comment>Guard ist ausgeschaltet (Einstellungen > Schutz (IPS) > Externe Anwendungen).</comment>');
            return self::SUCCESS;
        }

        $result = GuardSync::sync();
        $status = GuardSync::status();
        $output->writeln(sprintf('Ereignisse übernommen: <comment>%d</comment>, Sperren eingetragen: <comment>%d</comment>', $result['events'], $result['blocks']));
        $output->writeln('Abbild: ' . ($result['exported'] ? '<info>geschrieben</info>' : '<error>Fehler beim Schreiben</error>') . ' (' . $status['dir'] . ')');
        $output->writeln(sprintf('Lokale Sperren des Guards: <comment>%d</comment>', $status['pending']));

        return $result['exported'] ? self::SUCCESS : self::FAILURE;
    }
}
