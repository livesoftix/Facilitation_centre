<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

// A fresh install seeds its tenant and admin from the multitenancy
// migration, which never creates a configuration row: only
// POST /api/setup inserts one, and it refuses to run once a tenant
// exists. So on a fresh install the configuration table is empty
// for the tenant, POST /api/login returns config: null, and the
// dashboard crashes reading config.centerName ("Cannot read
// properties of null (reading 'centerName')") right after a
// successful sign-in. Seed a default row for every tenant that
// lacks one (center name from the tenant, child age threshold 12,
// the same default /api/setup uses).
return new class extends Migration
{
    public function up(): void
    {
        $stamp = now('UTC')->format('Y-m-d\\TH:i:s.v\\Z');
        $nextId = (int) (DB::table('configuration')->max('id') ?? 0);
        foreach (DB::table('tenants')->orderBy('created_at')->get() as $tenant) {
            if (DB::table('configuration')->where('tenant_id', $tenant->id)->exists()) {
                continue;
            }
            $nextId++;
            DB::table('configuration')->insert([
                'id' => $nextId,
                'tenant_id' => $tenant->id,
                'center_name' => $tenant->name,
                'child_under' => 12,
                'created_at' => $stamp,
            ]);
        }
    }

    public function down(): void
    {
        // No down migration: deleting the seeded rows would
        // reintroduce the crash for tenants whose settings were
        // never filled in.
    }
};
