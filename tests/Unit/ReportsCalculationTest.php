<?php

namespace Tests\Unit;

use App\Http\Controllers\CenterApiController;
use PHPUnit\Framework\TestCase;

// Pure calculation helpers for the Phase 1 reports. These tests need
// no database: the helpers only use strtotime()/arithmetic on the UTC
// ISO timestamps stored on tickets.
class ReportsCalculationTest extends TestCase
{
    public function test_split_times_waiting_plus_processing_equals_total(): void
    {
        $split = CenterApiController::splitTimes(
            '2026-12-05T05:00:00.000Z',
            '2026-12-05T05:10:00.000Z',
            '2026-12-05T05:40:00.000Z'
        );

        $this->assertSame(600, $split['waiting']);
        $this->assertSame(1800, $split['processing']);
        $this->assertSame(2400, $split['total']);
        $this->assertSame($split['total'], $split['waiting'] + $split['processing']);
    }

    public function test_split_times_missing_scan_or_completion_is_null(): void
    {
        // Open ticket: no scan, no completion.
        $open = CenterApiController::splitTimes('2026-12-05T05:00:00.000Z', null, null);
        $this->assertSame(['waiting' => null, 'processing' => null, 'total' => null], $open);

        // Scanned but not completed: waiting is known, the rest is not.
        $scanned = CenterApiController::splitTimes('2026-12-05T05:00:00.000Z', '2026-12-05T05:10:00.000Z', null);
        $this->assertSame(600, $scanned['waiting']);
        $this->assertNull($scanned['processing']);
        $this->assertNull($scanned['total']);
    }

    public function test_median_seconds_odd_even_and_empty(): void
    {
        $this->assertSame(20.0, CenterApiController::medianSeconds([10, 30, 20]));
        $this->assertSame(25.0, CenterApiController::medianSeconds([10, 20, 30, 40]));
        $this->assertSame(7.5, CenterApiController::medianSeconds([5, 10]));
        $this->assertNull(CenterApiController::medianSeconds([]));
        $this->assertSame(20.0, CenterApiController::medianSeconds([null, 20]));
    }

    public function test_pending_age_band_boundaries(): void
    {
        $this->assertSame('same_day', CenterApiController::ageBand(0));
        $this->assertSame('one_day', CenterApiController::ageBand(1));
        $this->assertSame('two_to_three_days', CenterApiController::ageBand(2));
        $this->assertSame('two_to_three_days', CenterApiController::ageBand(3));
        $this->assertSame('over_three_days', CenterApiController::ageBand(4));
        $this->assertSame('over_three_days', CenterApiController::ageBand(30));
    }

    public function test_pending_age_days_uses_whole_days(): void
    {
        $now = strtotime('2026-12-05T10:00:00.000Z');
        // Created 23 hours ago: still the same-day band.
        $this->assertSame(0, CenterApiController::pendingAgeDays('2026-12-04T11:00:00.000Z', $now));
        // Created 25 hours ago: 1 day.
        $this->assertSame(1, CenterApiController::pendingAgeDays('2026-12-04T09:00:00.000Z', $now));
        // Created 4 days ago: over 3 days.
        $this->assertSame(4, CenterApiController::pendingAgeDays('2026-12-01T10:00:00.000Z', $now));
        // Future timestamp (clock skew) never goes negative.
        $this->assertSame(0, CenterApiController::pendingAgeDays('2026-12-06T10:00:00.000Z', $now));
    }

    public function test_completion_rate(): void
    {
        $this->assertSame(75.0, CenterApiController::completionRate(3, 4));
        $this->assertSame(0.0, CenterApiController::completionRate(0, 5));
        $this->assertNull(CenterApiController::completionRate(0, 0));
    }

    public function test_age_band_labels(): void
    {
        $this->assertSame('Same day', CenterApiController::ageBandLabel('same_day'));
        $this->assertSame('1 day', CenterApiController::ageBandLabel('one_day'));
        $this->assertSame('2–3 days', CenterApiController::ageBandLabel('two_to_three_days'));
        $this->assertSame('Over 3 days', CenterApiController::ageBandLabel('over_three_days'));
    }
}
