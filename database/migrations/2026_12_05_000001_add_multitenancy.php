<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;

// Multi-tenant SaaS (Citizen Desk, one domain, email login).
//
// - New `tenants` table: one row per company/department.
// - `tenant_id` added to every tenant-owned table: configuration,
//   services, subcategories, users, tickets, sessions, login_limits.
// - `users.is_super_admin`: platform super-admin (Softix). Only a
//   super-admin can create/suspend tenants and a tenant's first admin.
// - `users.is_active`: 0 = pending email-OTP activation, 1 = active.
// - New `activation_codes` table: hashed 6-digit codes, single use,
//   15-minute expiry (see CenterApiController).
//
// Existing live data migrates into tenant 1, named from the existing
// centre name. Nothing is deleted. The seeded platform super-admin
// (admin@softix.com) is pre-activated; its password is stored ONLY as
// the bcrypt hash below — never in plain text. It is a weak default
// password and MUST be changed immediately after first login.
//
// The pre-existing "Softix" admin account has no email address, so no
// email is invented for it: it is promoted to super-admin and kept as
// a legacy-username login (see CenterApiController::login). Its
// password is unchanged.
return new class extends Migration
{
    public function up(): void
    {
        Schema::create('tenants', function (Blueprint $table) {
            $table->string('id')->primary();
            $table->text('name');
            $table->string('code')->unique();
            $table->string('status')->default('active');
            $table->text('created_at');
        });

        Schema::create('activation_codes', function (Blueprint $table) {
            $table->string('id')->primary();
            $table->string('user_id');
            $table->text('code_hash');
            $table->bigInteger('expires_at');
            $table->integer('attempts')->default(0);
            $table->bigInteger('used_at')->nullable();
            $table->text('created_at');
            $table->index('user_id');
            $table->foreign('user_id')->references('id')->on('users');
        });

        foreach (['configuration', 'services', 'subcategories', 'users', 'tickets', 'sessions', 'login_limits'] as $table) {
            Schema::table($table, function (Blueprint $table) {
                $table->string('tenant_id')->nullable();
            });
        }
        Schema::table('users', function (Blueprint $table) {
            $table->integer('is_super_admin')->default(0);
            $table->integer('is_active')->default(1);
        });

        $stamp = now('UTC')->format('Y-m-d\TH:i:s.v\Z');

        // Tenant 1: everything that exists today belongs to it.
        $existingCentre = DB::table('configuration')->where('id', 1)->first();
        $tenantId = (string) Str::uuid();
        DB::table('tenants')->insert([
            'id' => $tenantId,
            'name' => $existingCentre->center_name ?? 'Facilitation Center',
            'code' => 'main',
            'status' => 'active',
            'created_at' => $stamp,
        ]);

        DB::table('configuration')->update(['tenant_id' => $tenantId]);
        DB::table('services')->update(['tenant_id' => $tenantId]);
        DB::table('subcategories')->update(['tenant_id' => $tenantId]);
        DB::table('users')->update(['tenant_id' => $tenantId, 'is_active' => 1]);
        DB::table('tickets')->update(['tenant_id' => $tenantId]);
        DB::table('login_limits')->update(['tenant_id' => $tenantId]);
        DB::table('sessions')->update(['tenant_id' => DB::raw('(SELECT tenant_id FROM users WHERE users.id = sessions.user_id)')]);

        // Legacy owner account: no email exists for it, so none is
        // invented. Promote it to platform super-admin, keep its
        // username and password exactly as they are.
        DB::table('users')
            ->whereNull('email')
            ->whereRaw('lower(username) = ?', ['softix'])
            ->update(['is_super_admin' => 1, 'is_active' => 1]);

        // Seeded platform super-admin. Pre-activated, no OTP needed.
        // Password is stored ONLY as this bcrypt hash. It is a weak
        // default and MUST be changed immediately after first login.
        // The hash MUST use the $2y$ prefix: Laravel 13's BcryptHasher
        // throws "This password does not use the Bcrypt algorithm" for
        // $2b$ hashes (PHP's password_get_info only recognises $2y$),
        // which crashed every admin@softix.com sign-in with a 500
        // until this was fixed (2026-12-05).
        if (! DB::table('users')->where('email', 'admin@softix.com')->exists()) {
            DB::table('users')->insert([
                'id' => (string) Str::uuid(),
                'tenant_id' => $tenantId,
                'username' => 'admin@softix.com',
                'email' => 'admin@softix.com',
                'password_hash' => '$2y$12$Fampf8HdwMJsHDU9cu5YPea/3414uutPdPyQ/MOl3JsY70rrMIhVa',
                'is_admin' => 1,
                'is_super_admin' => 1,
                'is_active' => 1,
                'department' => 'Administration',
                'created_at' => $stamp,
            ]);
        }
    }

    public function down(): void
    {
        Schema::dropIfExists('activation_codes');
        Schema::dropIfExists('tenants');
        foreach (['configuration', 'services', 'subcategories', 'users', 'tickets', 'sessions', 'login_limits'] as $table) {
            Schema::table($table, function (Blueprint $table) {
                $table->dropColumn('tenant_id');
            });
        }
        Schema::table('users', function (Blueprint $table) {
            $table->dropColumn(['is_super_admin', 'is_active']);
        });
    }
};
