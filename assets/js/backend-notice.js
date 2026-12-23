/* upkeep: Hinweisbalken im Backend schließen (gemerkt für die Sitzung des Browsers) */
(function ($) {
    'use strict';
    var store = 'upkeep_notice_closed_';
    function init() {
        $('[data-upk-notice]').each(function () {
            var key = store + this.getAttribute('data-upk-notice');
            try {
                if (window.sessionStorage.getItem(key)) {
                    $(this).remove();
                }
            } catch (e) {}
        });
    }
    $(document).on('click', '[data-upk-notice-close]', function () {
        var $notice = $(this).closest('[data-upk-notice]');
        try {
            window.sessionStorage.setItem(store + $notice.attr('data-upk-notice'), '1');
        } catch (e) {}
        $notice.remove();
    });
    $(document).on('rex:ready', init);
})(jQuery);
