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
            ->setDescription('Aktiviert oder deaktiviert den Wartungsmodus, zeigt den Stand oder wählt die Domains')
            ->addArgument(
                'target',
                InputArgument::REQUIRED,
                'Ziel: "frontend", "backend", "domains" oder "status"'
            )
            ->addArgument(
                'state',
                InputArgument::OPTIONAL,
                'Status: "on" oder "off"; bei "domains": "all" oder Domain-Namen mit Komma'
            )
            ->addOption('from', null, InputOption::VALUE_REQUIRED, 'Nur bei "on": Wartung erst ab diesem Zeitpunkt (z. B. "2026-12-24 18:00" oder "+1 hour")')
            ->addOption('until', null, InputOption::VALUE_REQUIRED, 'Nur bei "on": Wartung endet automatisch (z. B. "2026-12-24 22:00" oder "+2 hours")');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = $this->getStyle($input, $output);
        $io->title('Upkeep - Wartungsmodus');

        $target = $input->getArgument('target');
        $state = (string) $input->getArgument('state');

        if ('status' !== $target && !Upkeep::isModuleActive()) {
            $io->error('Die Wartung ist in den Einstellungen von upkeep ausgeschaltet (Allgemein > Funktionen).');
            return Command::FAILURE;
        }

        if ('status' === $target) {
            return $this->showStatus($io);
        }
        if ('domains' === $target) {
            return $this->setDomains($io, $state);
        }
        
        // Zielüberprüfung
        if (!in_array($target, ['frontend', 'backend'], true)) {
            $io->error('Ungültiges Ziel. Erlaubt sind "frontend", "backend", "domains" oder "status".');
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
        
        // "off" verwirft auch einen geplanten Beginn
        if (!$newState && Upkeep::getSchedule($target)['start'] > 0) {
            Upkeep::setSchedule(0, 0, 'console', $target);
            if (!$currentState) {
                $io->success(sprintf('Geplante Wartung für %s wurde verworfen.', $target));
                return Command::SUCCESS;
            }
        }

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

    /** Stand von Website, Backend, Domains und Zeitplan */
    private function showStatus($io): int
    {
        $addon = Upkeep::getAddon();
        $time = static fn (int $ts): string => $ts > 0 ? date('d.m.Y H:i', $ts) : '–';
        $rows = [];
        foreach (['frontend' => 'Website', 'backend' => 'Backend'] as $area => $label) {
            $schedule = Upkeep::getSchedule($area);
            $rows[] = [$label, $addon->getConfig($area . '_active', false) ? 'gesperrt' : 'offen', $time($schedule['start']), $time($schedule['end'])];
        }
        $io->table(['Bereich', 'Status', 'Beginn geplant', 'Ende geplant'], $rows);
        $domains = Upkeep::maintenanceDomains();
        if ([] !== $domains) {
            $locked = Upkeep::lockedDomains();
            $io->writeln('Domains der Website-Wartung: ' . (null === $locked ? 'alle (' . implode(', ', $domains) . ')' : implode(', ', $locked) . ' (von ' . count($domains) . ')'));
        }
        return Command::SUCCESS;
    }

    /** Domains der Website-Wartung: "all" oder Namen mit Komma */
    private function setDomains($io, string $value): int
    {
        $domains = Upkeep::maintenanceDomains();
        if (count($domains) < 2) {
            $io->note('Es gibt höchstens eine Domain; die Website-Wartung gilt immer für alle.');
            return Command::SUCCESS;
        }
        $addon = Upkeep::getAddon();
        if ('all' === $value) {
            $addon->setConfig('all_domains_locked', 1);
        } else {
            $names = array_values(array_filter(array_map('trim', explode(',', $value))));
            $unknown = array_diff($names, $domains);
            if ([] === $names || [] !== $unknown) {
                $io->error([] === $names ? 'Bitte "all" oder Domain-Namen angeben.' : 'Unbekannte Domain: ' . implode(', ', $unknown) . '. Vorhanden: ' . implode(', ', $domains));
                return Command::INVALID;
            }
            $addon->setConfig('domain_status', array_merge(array_fill_keys($domains, 0), array_fill_keys($names, 1)));
            $addon->setConfig('all_domains_locked', 0);
        }
        rex_extension::registerPoint(new rex_extension_point('UPKEEP_MAINTENANCE_CHANGED', ['area' => 'domains', 'source' => 'console']));
        $locked = Upkeep::lockedDomains();
        $io->success('Die Website-Wartung gilt für: ' . (null === $locked ? 'alle Domains' : implode(', ', $locked)) . '.');
        return Command::SUCCESS;
    }
}
