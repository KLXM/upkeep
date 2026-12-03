<?php

/**
 * Standardmuster des E-Mail-Schutzes (Code-Injection und Spam).
 *
 * Geprüft werden Benutzereingaben aus Kontaktformularen. Die Muster verlangen deshalb Code-Kontext
 * (Klammern mit Argument, Wortgrenzen, typische Syntax), damit gewöhnliche Sätze wie „Please include
 * my order number“ oder „Heizungssystem (Gas)“ nicht als Angriff gelten.
 * Wird von install.php (Neuinstallation) und install/mail_patterns_migrate.php (Update) genutzt.
 */

return [
    'critical_injection' => [
        'patterns' => [
            '/<script[^>]*>/i' => 'JavaScript Script-Tag Injection',
            '/<\/script>/i' => 'JavaScript Script-Tag Ende',
            '/javascript:(?!\s)/i' => 'JavaScript Protocol Injection',
            '/\bon(load|click|error|focus|blur|change|submit|mouseover)\s*=/i' => 'HTML Event Handler XSS',
            '/\beval\s*\(/i' => 'JavaScript eval() Ausführung',
            '/\balert\s*\(\s*(?:[\'"`\d]|document|window)/i' => 'JavaScript alert() Test',
            '/document\.(write|cookie|location)/i' => 'DOM Manipulation',
            '/window\.(open|location)/i' => 'Window Manipulation',
            '/<\?php/i' => 'PHP Code Injection Start',
            '/<\?=/i' => 'PHP Short Tag Injection',
            '/\b(?:exec|system|shell_exec|passthru|popen|proc_open)\s*\(\s*[\'"$]/i' => 'PHP Befehlsausführung',
            '/\b(?:file_get_contents|file_put_contents|fopen)\s*\(/i' => 'PHP Dateizugriff',
            '/\b(?:include|require)(?:_once)?\s*\(?\s*[\'"][^\'"]*(?:\.php|:\/\/)/i' => 'PHP Include Injection',
            '/\bunion\s+(?:all\s+)?select\b/i' => 'SQL UNION SELECT Injection',
            '/\b(?:drop|truncate|alter|create)\s+table\s+(?:if\s+(?:not\s+)?exists\s+)?[`\w.]+\s*(?:;|--|#|\(|$|\b(?:add|modify|drop|rename)\b)/im' => 'SQL Tabellen-Befehl',
            '/\bdelete\s+from\s+[`\w.]+\s+where\b/i' => 'SQL DELETE FROM Injection',
            '/\binsert\s+into\s+[`\w.]+\s*(?:\(|values\b|select\b)/i' => 'SQL INSERT INTO Injection',
            '/\bupdate\s+[`\w.]+\s+set\s+[`\w]+\s*=/i' => 'SQL UPDATE SET Injection',
            '/<!--\s*#(exec|include|echo|config)/i' => 'SSI Server-Side Includes',
            '/\|\s*(?:ls|cat|grep|find|wget|curl)\s+(?:-\w|\/|https?:)/i' => 'Command Injection Unix Tools',
            '/&&\s*(?:rm|mv|cp|chmod)\s+(?:-\w|\/)/i' => 'Command Injection File Operations',
            '/[;|`]\s*(?:whoami|id|uname(?:\s+-a)?)\s*(?:[;|`&#]|$)/im' => 'Command Injection System Info',
        ],
        'severity' => 'critical',
    ],

    'high_injection' => [
        'patterns' => [
            '/<iframe[^>]*>/i' => 'Iframe Injection',
            '/<object[^>]*>/i' => 'Object Tag Injection',
            '/<embed[^>]*>/i' => 'Embed Tag Injection',
            '/<link[^>]*rel\s*=\s*["\']?(import|preload|prefetch)["\']?[^>]*>/i' => 'Link Import Injection',
            '/<meta[^>]*http-equiv\s*=\s*["\']?(refresh|set-cookie|content-security-policy)["\']?[^>]*>/i' => 'Meta HTTP-Equiv Injection',
            '/<base\s[^>]*href/i' => 'Base Tag Injection',
            '/<form[^>]*action\s*=\s*["\']?https?:\/\/[^"\'>\s]+["\']?[^>]*>/i' => 'External Form Action Injection',
            '/data:\s*text\/(html|javascript)/i' => 'Data URI HTML/JS Injection',
            '/\bset(?:Timeout|Interval)\s*\(\s*[\'"`\w]/' => 'JavaScript setTimeout/setInterval',
            '/\bnew\s+Function\s*\(/' => 'JavaScript Function Constructor',
        ],
        'severity' => 'high',
    ],

    'medium_injection' => [
        'patterns' => [
            '/\bexpression\s*\(/i' => 'CSS expression() JavaScript Ausführung',
            '/\bbehavior\s*:\s*url\s*\(/i' => 'CSS behavior: Script Laden',
            '/vbscript:(?!\s)/i' => 'vbscript: URLs',
            '/data\s*:\s*(?:text|application)\/javascript\s*;\s*base64\s*,/i' => 'Base64 JavaScript Data URL',
            '/style\s*=\s*["\'][^"\']*(?:expression\s*\(|javascript:|vbscript:)/i' => 'Style-Attribut mit Script',
        ],
        'severity' => 'medium',
    ],

    'high_spam' => [
        'patterns' => [
            '/\bclick here now\b/i' => 'Spam: Urgent Action Required',
            '/\burgent\b.{0,20}\baction\b.{0,20}\brequired\b/i' => 'Spam: Urgent Action',
            '/\bcongratulations\b.{0,30}\bwinner\b/i' => 'Spam: Lottery Winner',
            '/\bclaim\b.{0,20}\bprize\b/i' => 'Spam: Claim Prize',
            '/\blimited\b.{0,20}\btime\b.{0,20}\boffer\b/i' => 'Spam: Limited Time Offer',
            '/\bact\s+now\b/i' => 'Spam: Act Now',
            '/\bmillions?\s+(?:of\s+)?(?:us\s+)?dollars?\b/i' => 'Spam: Millions of Dollars',
            '/\bnigerian\b.{0,20}\bprince\b/i' => 'Spam: Nigerian Prince',
            '/\binheritance\b.{0,30}\bfunds?\b/i' => 'Spam: Inheritance Fund',
            '/\bcovid\b.{0,20}\bvaccine\b.{0,20}\bscam\b/i' => 'Spam: COVID Vaccine Scam',
        ],
        'severity' => 'high',
    ],

    'medium_spam' => [
        'patterns' => [
            '/\bfree\s+money\b/i' => 'Spam: Free Money',
            '/\bwork\s+from\s+home\b/i' => 'Spam: Work From Home',
            '/\bmake\s+money\s+fast\b/i' => 'Spam: Make Money Fast',
            '/\bguaranteed\s+income\b/i' => 'Spam: Guaranteed Income',
            '/\bno\s+investment\b/i' => 'Spam: No Investment',
            '/\b100\s?%\s+free\b/i' => 'Spam: 100% Free',
            '/\brisk[\s-]free\b/i' => 'Spam: Risk Free',
            '/\bsatisfaction\s+guaranteed\b/i' => 'Spam: Satisfaction Guaranteed',
        ],
        'severity' => 'medium',
    ],

    'low_spam' => [
        'patterns' => [
            '/\bunsubscribe\b/i' => 'Spam: Unsubscribe Link',
            '/\bspecial\s+offer\b/i' => 'Spam: Special Offer',
            '/\bdiscount\b/i' => 'Spam: Discount',
            '/\bsale\b/i' => 'Spam: Sale',
        ],
        'severity' => 'low',
    ],
];
