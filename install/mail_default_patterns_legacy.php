<?php

/**
 * Standardmuster des E-Mail-Schutzes bis 3.2.x (nur für die Migration in install/mail_patterns_migrate.php).
 */

return [
        // Kritische Code-Injection Patterns
        'critical_injection' => [
            'patterns' => [
                '/<script[^>]*>/i' => 'JavaScript Script-Tag Injection',
                '/<\/script>/i' => 'JavaScript Script-Tag Ende',
                '/javascript:/i' => 'JavaScript Protocol Injection',
                '/on(load|click|error|focus|blur|change|submit|mouseover)\s*=/i' => 'HTML Event Handler XSS',
                '/eval\s*\(/i' => 'JavaScript eval() Ausführung',
                '/alert\s*\(/i' => 'JavaScript alert() Test',
                '/document\.(write|cookie|location)/i' => 'DOM Manipulation',
                '/window\.(open|location)/i' => 'Window Manipulation',
                '/<\?php/i' => 'PHP Code Injection Start',
                '/<\?=/i' => 'PHP Short Tag Injection',
                '/<\?\s/i' => 'PHP Code Block Start',
                '/\?>/i' => 'PHP Code Block Ende',
                '/exec\s*\(/i' => 'PHP exec() Ausführung',
                '/system\s*\(/i' => 'PHP system() Ausführung',
                '/shell_exec\s*\(/i' => 'PHP shell_exec() Ausführung',
                '/passthru\s*\(/i' => 'PHP passthru() Ausführung',
                '/file_get_contents\s*\(/i' => 'PHP File Access',
                '/file_put_contents\s*\(/i' => 'PHP File Write',
                '/fopen\s*\(/i' => 'PHP File Open',
                '/include\s+/i' => 'PHP Include Injection',
                '/require\s+/i' => 'PHP Require Injection',
                '/union\s+select/i' => 'SQL UNION SELECT Injection',
                '/drop\s+table/i' => 'SQL DROP TABLE Injection',
                '/truncate\s+table/i' => 'SQL TRUNCATE TABLE Injection',
                '/delete\s+from/i' => 'SQL DELETE FROM Injection',
                '/insert\s+into/i' => 'SQL INSERT INTO Injection',
                '/update\s+.*set/i' => 'SQL UPDATE SET Injection',
                '/alter\s+table/i' => 'SQL ALTER TABLE Injection',
                '/create\s+table/i' => 'SQL CREATE TABLE Injection',
                '/<!--\s*#(exec|include|echo|config)/i' => 'SSI Server-Side Includes',
                '/\|\s*(ls|cat|grep|find|wget|curl)/i' => 'Command Injection Unix Tools',
                '/&&\s*(rm|mv|cp|chmod)/i' => 'Command Injection File Operations',
                '/;\s*(whoami|id|uname)/i' => 'Command Injection System Info'
            ],
            'severity' => 'critical'
        ],

        // Hohe Risiko Patterns
        'high_injection' => [
            'patterns' => [
                '/<iframe[^>]*>/i' => 'Iframe Injection',
                '/<object[^>]*>/i' => 'Object Tag Injection',
                '/<embed[^>]*>/i' => 'Embed Tag Injection',
                '/<link[^>]*rel\s*=\s*["\']?(import|preload|prefetch)["\']?[^>]*>/i' => 'Link Import Injection',
                '/<meta[^>]*http-equiv\s*=\s*["\']?(refresh|set-cookie|content-security-policy)["\']?[^>]*>/i' => 'Meta HTTP-Equiv Injection',
                '/<base[^>]*>/i' => 'Base Tag Injection',
                '/<form[^>]*action\s*=\s*["\']?https?:\/\/[^"\'>\s]+["\']?[^>]*>/i' => 'External Form Action Injection',
                '/data:\s*text\/(html|javascript)/i' => 'Data URI HTML/JS Injection',
                '/setTimeout\s*\(/i' => 'JavaScript setTimeout',
                '/setInterval\s*\(/i' => 'JavaScript setInterval',
                '/Function\s*\(/i' => 'JavaScript Function Constructor'
            ],
            'severity' => 'high'
        ],

        // Mittlere Risiko Patterns (CSS und Style)
        'medium_injection' => [
            'patterns' => [
                '/expression\s*\(/i' => 'CSS expression() JavaScript Ausführung',
                '/behavior\s*:/i' => 'CSS behavior: Script Laden',
                '/javascript\s*:/i' => 'CSS javascript: URLs',
                '/vbscript\s*:/i' => 'CSS vbscript: URLs',
                '/data\s*:\s*text\/html/i' => 'Data URL mit HTML',
                '/data\s*:\s*text\/javascript\s*;\s*base64\s*,/i' => 'Base64 JavaScript Data URL',
                '/data\s*:\s*application\/javascript\s*;\s*base64\s*,/i' => 'Base64 Application JavaScript',
                '/style\s*=.*expression/i' => 'Style Attribute expression',
                '/style\s*=.*javascript/i' => 'Style Attribute javascript',
                '/style\s*=.*vbscript/i' => 'Style Attribute vbscript'
            ],
            'severity' => 'medium'
        ],

        // Spam Patterns - Hohes Risiko
        'high_spam' => [
            'patterns' => [
                '/click here now/i' => 'Spam: Urgent Action Required',
                '/urgent.{0,20}action.{0,20}required/i' => 'Spam: Urgent Action',
                '/congratulations.{0,30}winner/i' => 'Spam: Lottery Winner',
                '/claim.{0,20}prize/i' => 'Spam: Claim Prize',
                '/limited.{0,20}time.{0,20}offer/i' => 'Spam: Limited Time Offer',
                '/act.{0,20}now/i' => 'Spam: Act Now',
                '/millions?.{0,20}dollars?/i' => 'Spam: Millions of Dollars',
                '/nigerian.{0,20}prince/i' => 'Spam: Nigerian Prince',
                '/inheritance.{0,30}fund/i' => 'Spam: Inheritance Fund',
                '/covid.{0,20}vaccine.{0,20}scam/i' => 'Spam: COVID Vaccine Scam'
            ],
            'severity' => 'high'
        ],

        // Spam Patterns - Mittleres Risiko
        'medium_spam' => [
            'patterns' => [
                '/free.{0,20}money/i' => 'Spam: Free Money',
                '/work.{0,20}from.{0,20}home/i' => 'Spam: Work From Home',
                '/make.{0,20}money.{0,20}fast/i' => 'Spam: Make Money Fast',
                '/guaranteed.{0,20}income/i' => 'Spam: Guaranteed Income',
                '/no.{0,20}investment/i' => 'Spam: No Investment',
                '/100%.{0,20}free/i' => 'Spam: 100% Free',
                '/risk.{0,20}free/i' => 'Spam: Risk Free',
                '/satisfaction.{0,20}guaranteed/i' => 'Spam: Satisfaction Guaranteed'
            ],
            'severity' => 'medium'
        ],

        // Spam Patterns - Niedriges Risiko
        'low_spam' => [
            'patterns' => [
                '/unsubscribe/i' => 'Spam: Unsubscribe Link',
                '/special.{0,20}offer/i' => 'Spam: Special Offer',
                '/discount/i' => 'Spam: Discount',
                '/sale/i' => 'Spam: Sale'
            ],
            'severity' => 'low'
        ],

        // Bogus Code & Obfuscation Patterns
        'bogus_code' => [
            'patterns' => [
                '/data\s*:\s*text\/javascript\s*;\s*base64\s*,/i' => 'Base64-encoded JavaScript',
                '/data\s*:\s*text\/html\s*;\s*base64\s*,/i' => 'Base64-encoded HTML mit Script',
                '/\\x[0-9a-f]{2}/i' => 'Hex-encoded JavaScript',
                '/\\u[0-9a-f]{4}/i' => 'Unicode-Escapes in JavaScript',
                '/eval\s*\(\s*atob\s*\(/i' => 'Obfuscated eval statements',
                '/["\']\s*\+\s*["\']/' => 'String concatenation obfuscation',
                '/new\s+Function\s*\(/i' => 'Dynamic function creation',
                '/<script[^>]*src\s*=\s*["\'][^"\']*["\'][^>]*>/i' => 'Obfuscated script tags'
            ],
            'severity' => 'critical'
        ],

        // Advanced Persistent Threats (APT)
        'apt_patterns' => [
            'patterns' => [
                '/base64_decode\s*\([^)]*\)\s*\|\s*sh/i' => 'Command injection via encoded commands',
                '/php:\/\/input/i' => 'PHP wrappers exploitation',
                '/php:\/\/filter/i' => 'PHP wrappers exploitation',
                '/curl\s+.*--data/i' => 'Data exfiltration attempts',
                '/wget\s+.*--post/i' => 'Data exfiltration attempts'
            ],
            'severity' => 'critical'
        ],

        // Zero-Day & Emerging Threats
        'zero_day' => [
            'patterns' => [
                '/\$\{[^}]+\}/i' => 'Log4j-style attacks (JNDI)',
                '/\{\{.*\}\}/i' => 'Template injection',
                '/\{\%.*\%\}/i' => 'Template injection',
                '/\{\{.*config.*\}\}/i' => 'SSTI (Server-Side Template Injection)'
            ],
            'severity' => 'critical'
        ],

        // E-Mail-spezifische Patterns
        'email_specific' => [
            'patterns' => [
                '/!{2,}/' => 'Mehrfachausrufezeichen',
                '/[A-Z]{5,}/' => 'Großbuchstaben-Blöcke',
                '/\b(\w+)\s+\1\b/i' => 'Wiederholte Wörter'
            ],
            'severity' => 'low'
        ]
    ];
