<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        // Idempotent: the live database predates Laravel migrations,
        // so these columns may already exist.
        if (! Schema::hasColumn('users', 'email')) {
            Schema::table('users', function (Blueprint $table) {
                // string, not text: MySQL rejects TEXT columns in unique
                // keys (error 1170).
                $table->string('email')->nullable()->unique();
            });
        }
        if (! Schema::hasColumn('tickets', 'cnic')) {
            Schema::table('tickets', function (Blueprint $table) {
                $table->text('cnic')->nullable();
            });
        }
    }

    public function down(): void
    {
        Schema::table('users', function (Blueprint $table) {
            $table->dropColumn('email');
        });
        Schema::table('tickets', function (Blueprint $table) {
            $table->dropColumn('cnic');
        });
    }
};
