<?php

use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use KLXM\Upkeep\Upkeep;

/**
 * Konsolen-Kommando zum Aktivieren/Deaktivieren des Wartungsmodus
 */
class rex_upkeep_mode_command extends rex_console_command
{
    protected function configure(): void
    {
        $this
            ->setName('upkeep:mode')
            ->setDescription('Aktiviert oder deaktiviert den Wartungsmodus')
            ->addArgument(
                'target',
                InputArgument::REQUIRED,
                'Ziel: "frontend" oder "backend"'
            )
            ->addArgument(
                'state',
                InputArgument::REQUIRED,
                'Status: "on" oder "off"'
            )
            ->addOption('from', null, InputOption::VALUE_REQUIRED, 'Nur bei "on": Wartung erst ab diesem Zeitpunkt (z. B. "2026-12-24 18:00" oder "+1 hour")')
            ->addOption('until', null, InputOption::VALUE_REQUIRED, 'Nur bei "on": Wartung endet automatisch (z. B. "2026-12-24 22:00" oder "+2 hours")');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = $this->getStyle($input, $output);
        $io->title('Upkeep - Wartungsmodus');

        $target = $input->getArgument('target');
        $state = $input->getArgument('state');
        
        // Zielüberprüfung
        if (!in_array($target, ['frontend', 'backend'], true)) {
            $io->error('Ungültiges Ziel. Erlaubt sind "frontend" oder "backend".');
            return Command::INVALID;
        }
        
        // Statusüberprüfung
        if (!in_array($state, ['on', 'off'], true)) {
            $io->error('Ungültiger Status. Erlaubt sind "on" oder "off".');
            return Command::INVALID;
        }
        
        $from = $input->getOption('from');
        $until = $input->getOption('until');
        if (null !== $from || null !== $until) {
            if ('on' !== $state) {
                $io->error('--from und --until gibt es nur zusammen mit "on".');
                return Command::INVALID;
            }
            $start = null !== $from ? strtotime((string) $from) : 0;
            $end = null !== $until ? strtotime((string) $until) : 0;
            if (false === $start || false === $end) {
                $io->error('Ungültige Zeitangabe.');
                return Command::INVALID;
            }
            if ($end > 0 && $end <= max((int) $start, time())) {
                $io->error($end <= time() ? 'Das Ende liegt in der Vergangenheit.' : 'Das Ende liegt vor dem Beginn.');
                return Command::INVALID;
            }
            // Ohne --from sofort einschalten
            if (0 === $start) {
                Upkeep::setMaintenance($target, true, 'console');
            }
            $error = Upkeep::setSchedule((int) $start, (int) $end, 'console', $target);
            if (null !== $error) {
                $io->error('end_past' === $error ? 'Das Ende liegt in der Vergangenheit.' : 'Das Ende liegt vor dem Beginn.');
                return Command::INVALID;
            }
            $schedule = Upkeep::getSchedule($target);
            $io->success(sprintf(
                'Wartung %s: %s, Ende: %s.',
                'backend' === $target ? 'des Backends' : 'der Website',
                $schedule['start'] > 0 ? 'beginnt ' . date('d.m.Y H:i', $schedule['start']) : 'aktiv',
                $schedule['end'] > 0 ? date('d.m.Y H:i', $schedule['end']) : 'offen'
            ));
            return Command::SUCCESS;
        }

        $addon = Upkeep::getAddon();
        $configKey = $target . '_active';
        $currentState = (bool) $addon->getConfig($configKey);
        $newState = $state === 'on';
        
        // Wenn aktueller Status = neuer Status, Warnung ausgeben
        if ($currentState === $newState) {
            $stateText = $newState ? 'aktiviert' : 'deaktiviert';
            $io->warning(sprintf(
                'Der Wartungsmodus für %s ist bereits %s.',
                $target,
                $stateText
            ));
            return Command::SUCCESS;
        }
        
        // Status ändern
        Upkeep::setMaintenance($target, $newState, 'console');
        
        // Erfolg melden
        $stateText = $newState ? 'aktiviert' : 'deaktiviert';
        $io->success(sprintf(
            'Der Wartungsmodus für %s wurde erfolgreich %s.',
            $target,
            $stateText
        ));
        
        return Command::SUCCESS;
    }
}
