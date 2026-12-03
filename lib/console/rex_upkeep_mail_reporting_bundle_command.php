<?php
/**
 * Upkeep AddOn - Mail Reporting Console Command
 * 
 * @author KLXM Crossmedia
 * @version 1.9.0
 */

use KLXM\Upkeep\MailReporting;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class rex_upkeep_mail_reporting_bundle_command extends rex_console_command
{
    protected function configure(): void
    {
        $this
            ->setName('upkeep:mail-reporting:send-bundle')
            ->setDescription('Send bundled Upkeep reports via email')
            ->addOption('interval', 'i', InputOption::VALUE_REQUIRED, 'Time interval in seconds for bundling reports (default: setting mail_reporting_bundle_interval)')
            ->addOption('force', 'f', InputOption::VALUE_NONE, 'Force sending even if mail reporting is disabled')
            ->addOption('test', 't', InputOption::VALUE_NONE, 'Send test email instead of bundle')
            ->setHelp('This command sends bundled reports from Upkeep Mail Reporting system');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = $this->getStyle($input, $output);
        
        // Check if mail reporting is enabled
        if (!MailReporting::isEnabled() && !$input->getOption('force')) {
            $io->error('Mail reporting is disabled. Use --force to send anyway.');
            return 1;
        }
        
        if ($input->getOption('test')) {
            return $this->sendTestEmail($io);
        }
        
        return $this->sendBundleReport($input, $io);
    }
    
    private function sendTestEmail($io): int
    {
        $io->text('Sending test email...');
        
        try {
            if (MailReporting::sendTestEmail()) {
                $io->success('Test email sent successfully to: ' . MailReporting::getEmail());
                return 0;
            } else {
                $io->error('Failed to send test email. Check your mail configuration.');
                return 1;
            }
        } catch (Exception $e) {
            $io->error('Error sending test email: ' . $e->getMessage());
            return 1;
        }
    }
    
    private function sendBundleReport(InputInterface $input, $io): int
    {
        $option = $input->getOption('interval');
        $interval = ($option === null || $option === '') ? MailReporting::getBundleInterval() : (int) $option;
        
        if ($interval < 300) {
            $io->error('Interval must be at least 300 seconds (5 minutes)');
            return 1;
        }
        
        // Täglicher Statusbericht (nur wenn mail_reporting_status_reports aktiv und fällig)
        $status = MailReporting::maybeSendStatusReport();
        if ($status !== null) {
            $status ? $io->text('Status report sent.') : $io->warning('Status report could not be sent.');
        }

        // Alle noch nicht versendeten Berichte; das Intervall begrenzt nur die Fehler aus dem Systemlog
        $pending = count(MailReporting::getLogFiles());
        $io->text($pending > 0 ? "Found {$pending} pending reports." : 'No pending reports (system log errors are still checked).');

        try {
            if (MailReporting::sendBundleReport($interval)) {
                $io->success('Bundle report done (' . MailReporting::getEmail() . ').');
                return 0;
            } else {
                $io->error('Failed to send bundle report. Check your mail configuration.');
                return 1;
            }
        } catch (Exception $e) {
            $io->error('Error sending bundle report: ' . $e->getMessage());
            return 1;
        }
    }
}