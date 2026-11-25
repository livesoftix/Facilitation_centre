<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table('users', function (Blueprint $table) {
            $table->text('email')->nullable()->unique();
        });
        Schema::table('tickets', function (Blueprint $table) {
            $table->text('cnic')->nullable();
        });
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
