<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

// The app stores millisecond-epoch timestamps (13 digits, ~1.79
// trillion) in these columns, but they were created as signed 32-bit
// MySQL `integer` (max 2,147,483,647). The app was developed against
// SQLite (64-bit ints), so this never showed up locally. On MySQL the
// INSERT fails with:
//
//   SQLSTATE[22003]: Numeric value out of range: 1264 Out of range
//   value for column 'expires_at'
//
// which broke POST /api/password/forgot (no code row is ever created,
// so the mail step never runs) and login (login_limits.reset_at,
// same error). Fix: widen the four columns to BIGINT. The
// millisecond convention stays; only the column types change.
//
// MySQL only: SQLite integers are already 64-bit, and SQLite does
// not support ALTER ... MODIFY. Already-migrated databases get the
// fix from this migration; fresh installs get BIGINT from the start
// via the CREATE migrations (also fixed in this branch).
return new class extends Migration
{
    /**
     * @var array<int, array{table: string, column: string}>
     */
    private array $columns = [
        ['table' => 'activation_codes', 'column' => 'expires_at'],
        ['table' => 'activation_codes', 'column' => 'used_at'],
        ['table' => 'login_limits', 'column' => 'reset_at'],
        ['table' => 'sessions', 'column' => 'expires_at'],
    ];

    public function up(): void
    {
        if (DB::getDriverName() !== 'mysql') {
            return;
        }

        foreach ($this->columns as $target) {
            $this->toBigint($target['table'], $target['column']);
        }
    }

    public function down(): void
    {
        // No safe down migration: values already stored are
        // millisecond timestamps far above the 32-bit integer range,
        // so shrinking these columns back to INT would fail (or
        // silently truncate). Leave BIGINT in place.
    }

    private function toBigint(string $table, string $column): void
    {
        $row = DB::selectOne(
            'SELECT DATA_TYPE, IS_NULLABLE FROM INFORMATION_SCHEMA.COLUMNS'
            . ' WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?',
            [$table, $column]
        );

        // Table/column missing (e.g. a partial install): nothing to fix.
        if (! $row) {
            return;
        }

        // Already BIGINT: altering again would rebuild the table for
        // no reason, so skip it.
        if (strtolower((string) $row->DATA_TYPE) === 'bigint') {
            return;
        }

        $nullability = $row->IS_NULLABLE === 'YES' ? 'NULL' : 'NOT NULL';
        DB::statement("ALTER TABLE `{$table}` MODIFY `{$column}` BIGINT {$nullability}");
    }
};
