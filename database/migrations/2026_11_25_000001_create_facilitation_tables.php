<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        // Idempotent: the live database's tables predate Laravel
        // migrations, so on an existing install every table below may
        // already exist. Skip creating what is already there instead
        // of failing the whole migrate run.
        if (! Schema::hasTable('configuration')) {
            Schema::create('configuration', function (Blueprint $table) {
                $table->integer('id')->primary();
                $table->text('center_name');
                $table->text('response_basis')->nullable();
                $table->integer('child_under')->nullable();
                $table->text('created_at');
            });
        }

        if (! Schema::hasTable('services')) {
            Schema::create('services', function (Blueprint $table) {
                $table->string('id')->primary();
                $table->text('name')->unique();
            });
        }

        if (! Schema::hasTable('users')) {
            Schema::create('users', function (Blueprint $table) {
                $table->string('id')->primary();
                $table->text('username')->unique();
                $table->text('password_hash');
                $table->integer('is_admin')->default(0);
                $table->text('department')->nullable();
                $table->text('created_at');
            });
        }

        if (! Schema::hasTable('subcategories')) {
            Schema::create('subcategories', function (Blueprint $table) {
                $table->string('id')->primary();
                $table->string('service_id');
                $table->text('name');
                $table->unique(['service_id', 'name'], 'subcategory_name');
                $table->foreign('service_id')->references('id')->on('services');
            });
        }

        if (! Schema::hasTable('sessions')) {
            Schema::create('sessions', function (Blueprint $table) {
                $table->string('token_hash')->primary();
                $table->string('user_id');
                $table->text('platform_id');
                $table->text('csrf');
                $table->bigInteger('expires_at');
                $table->index('user_id', 'sessions_user');
                $table->foreign('user_id')->references('id')->on('users');
            });
        }

        if (! Schema::hasTable('tickets')) {
            Schema::create('tickets', function (Blueprint $table) {
                $table->increments('number');
                $table->text('id')->unique();
                $table->text('request_key')->unique();
                $table->text('name');
                $table->text('mobile')->nullable();
                $table->text('father')->nullable();
                $table->text('gender')->nullable();
                $table->integer('age')->nullable();
                $table->text('description')->nullable();
                $table->string('service_id');
                $table->string('subcategory_id')->nullable();
                $table->text('status')->default('Open');
                $table->text('created_at');
                $table->text('first_scanned_at')->nullable();
                $table->text('completed_at')->nullable();
                $table->string('created_by');
                $table->string('completed_by')->nullable();
                $table->index(['created_at', 'service_id'], 'tickets_date_service');
                $table->index('status', 'tickets_status');
                $table->foreign('service_id')->references('id')->on('services');
                $table->foreign('subcategory_id')->references('id')->on('subcategories');
                $table->foreign('created_by')->references('id')->on('users');
                $table->foreign('completed_by')->references('id')->on('users');
            });
        }

        if (! Schema::hasTable('login_limits')) {
            Schema::create('login_limits', function (Blueprint $table) {
                $table->string('key')->primary();
                $table->integer('attempts')->default(0);
                $table->bigInteger('reset_at');
            });
        }
    }

    public function down(): void
    {
        Schema::dropIfExists('login_limits');
        Schema::dropIfExists('tickets');
        Schema::dropIfExists('sessions');
        Schema::dropIfExists('subcategories');
        Schema::dropIfExists('users');
        Schema::dropIfExists('services');
        Schema::dropIfExists('configuration');
    }
};
