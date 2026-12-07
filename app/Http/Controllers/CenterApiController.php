<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Str;
use Symfony\Component\HttpFoundation\Response;

class CenterApiController extends Controller
{
    private const PLATFORM = 'local-owner';

    public function handle(Request $request, ?string $path = null): Response
    {
        try {
            return $this->dispatch($request, '/api/'.ltrim((string) $path, '/'));
        } catch (ApiFail $e) {
            return $this->json(['error' => $e->getMessage(), 'code' => $e->errorCode], $e->status);
        } catch (\Throwable $e) {
            report($e);

            return $this->json(['error' => 'The request could not be completed. Please try again.'], 500);
        }
    }

    private function dispatch(Request $request, string $path): Response
    {
        $method = $request->method();
        $session = $this->session($request);
        $user = $session ? (object) [
            'id' => $session->user_id,
            'username' => $session->username,
            'email' => $session->email,
            'is_admin' => $session->is_admin,
            'is_super_admin' => $session->is_super_admin,
            'is_active' => $session->is_active,
            'department' => $session->department,
            'tenant_id' => $session->tenant_id,
            'tenant_name' => $session->tenant_name,
        ] : null;
        // The centre configuration belongs to the signed-in user's tenant.
        $config = $user ? DB::table('configuration')->where('tenant_id', $user->tenant_id)->first() : null;

        if ($method === 'GET' && $path === '/api/status') {
            return $this->json([
                'configured' => DB::table('tenants')->exists(),
                'user' => $this->publicUser($user),
                'csrf' => $session->csrf ?? null,
                'config' => $this->configPublic($config),
            ]);
        }

        if ($method !== 'GET') {
            if ($request->header('X-FC-Request') !== '1') {
                throw new ApiFail('Invalid request.', 403);
            }
            $origin = $request->header('Origin');
            if (($origin && $origin !== $request->getSchemeAndHttpHost()) || $request->header('Sec-Fetch-Site') === 'cross-site') {
                throw new ApiFail('Cross-origin request rejected.', 403);
            }
            if ($session && $request->header('X-CSRF-Token') !== $session->csrf) {
                throw new ApiFail('Refresh the page and try again.', 403);
            }
        }

        if ($method === 'POST' && $path === '/api/setup') {
            if (DB::table('tenants')->exists()) {
                throw new ApiFail('Center already configured.', 409);
            }
            $body = $this->body($request);
            $email = $this->email($body['email'] ?? $body['username'] ?? null);
            $center = $this->text($body['centerName'] ?? null, 'Center name', 100, true);
            $id = (string) Str::uuid();
            $tenantId = (string) Str::uuid();
            $stamp = $this->stamp();
            $code = $this->tenantCode($center);
            try {
                DB::transaction(function () use ($center, $stamp, $id, $tenantId, $code, $email, $body) {
                    DB::table('tenants')->insert([
                        'id' => $tenantId, 'name' => $center, 'code' => $code, 'status' => 'active', 'created_at' => $stamp,
                    ]);
                    DB::table('configuration')->insert([
                        'id' => 1, 'tenant_id' => $tenantId, 'center_name' => $center, 'created_at' => $stamp, 'child_under' => 12,
                    ]);
                    DB::table('users')->insert([
                        'id' => $id, 'tenant_id' => $tenantId, 'username' => $email,
                        'password_hash' => Hash::make($this->password($body['password'] ?? null)),
                        'is_admin' => 1, 'is_super_admin' => 1, 'is_active' => 1, 'department' => 'Administration', 'email' => $email, 'created_at' => $stamp,
                    ]);
                    foreach (['NADRA', 'Passport', 'Police'] as $service) {
                        DB::table('services')->insert(['id' => (string) Str::uuid(), 'tenant_id' => $tenantId, 'name' => $service]);
                    }
                });
            } catch (\Throwable $e) {
                if (DB::table('tenants')->exists()) {
                    throw new ApiFail('Setup already complete. Please sign in.', 409);
                }
                throw $e;
            }

            return $this->createSession((object) ['id' => $id, 'username' => $email, 'email' => $email, 'is_admin' => 1, 'is_super_admin' => 1, 'is_active' => 1, 'department' => 'Administration', 'tenant_id' => $tenantId, 'tenant_name' => $center]);
        }

        if ($method === 'POST' && $path === '/api/login') {
            if (! DB::table('tenants')->exists()) {
                throw new ApiFail('Complete the initial setup first.', 409);
            }
            $body = $this->body($request);
            $identifier = strtolower(trim((string) ($body['email'] ?? $body['username'] ?? '')));
            $password = is_string($body['password'] ?? null) ? $body['password'] : '';
            if ($identifier === '' || strlen($identifier) > 120 || strlen($password) > 128) {
                throw new ApiFail('Invalid email or password.', 401);
            }
            $key = hash('sha256', self::PLATFORM.':login:'.$identifier);
            $time = (int) (microtime(true) * 1000);
            $row = DB::table('login_limits')->where('key', $key)->first();
            if (! $row || $row->reset_at < $time) {
                DB::table('login_limits')->updateOrInsert(['key' => $key], ['attempts' => 1, 'reset_at' => $time + 900000, 'tenant_id' => null]);
            } else {
                DB::table('login_limits')->where('key', $key)->update(['attempts' => $row->attempts + 1]);
            }
            if (DB::table('login_limits')->where('key', $key)->value('attempts') > 10) {
                throw new ApiFail('Too many attempts. Try again in 15 minutes.', 429);
            }
            // The tenant comes from the user: look up by email, which
            // is globally unique. Legacy exception: the one pre-existing
            // owner account ("softix") has no email, so it may still
            // sign in with its username. No new non-email usernames
            // are created.
            $account = DB::table('users')->whereRaw('lower(email) = ?', [$identifier])->first();
            if (! $account && $identifier === 'softix') {
                $account = DB::table('users')->whereRaw('lower(username) = ?', ['softix'])->whereNull('email')->where('is_super_admin', 1)->first();
            }
            // A stored hash in a format the hasher cannot verify (e.g. a
            // $2b$ bcrypt hash, which Laravel 13 rejects) must fail as a
            // wrong password, never crash the login with a 500.
            try {
                $passwordOk = $account && Hash::check($password, $account->password_hash);
            } catch (\Throwable $e) {
                $passwordOk = false;
            }
            if (! $account || ! $passwordOk) {
                throw new ApiFail('Invalid email or password.', 401);
            }
            $tenant = DB::table('tenants')->where('id', $account->tenant_id)->first();
            if (! $tenant || $tenant->status !== 'active') {
                throw new ApiFail('This company is suspended. Contact Softix.', 401);
            }
            if (! (int) ($account->is_active ?? 1)) {
                throw new ApiFail('Account not activated yet. Enter the code emailed to you, or request a new one.', 401, 'not_activated');
            }
            DB::table('login_limits')->where('key', $key)->delete();

            return $this->createSession($account);
        }

        // Email OTP activation (public: no session yet).
        if ($method === 'POST' && $path === '/api/activate') {
            $body = $this->body($request);
            $email = $this->email($body['email'] ?? null);
            $code = preg_replace('/\D/', '', (string) ($body['code'] ?? ''));
            $account = DB::table('users')->whereRaw('lower(email) = ?', [$email])->first();
            if (! $account) {
                throw new ApiFail('Invalid or expired code.', 401);
            }
            $tenant = DB::table('tenants')->where('id', $account->tenant_id)->first();
            if (! $tenant || $tenant->status !== 'active') {
                throw new ApiFail('This company is suspended. Contact Softix.', 401);
            }
            if ((int) ($account->is_active ?? 1)) {
                throw new ApiFail('This account is already activated. Please sign in.', 409);
            }
            $this->verifyActivationCode($account, $code);
            DB::table('users')->where('id', $account->id)->update(['is_active' => 1]);
            DB::table('activation_codes')->where('user_id', $account->id)->delete();

            return $this->createSession($account);
        }

        if ($method === 'POST' && $path === '/api/activate/resend') {
            $body = $this->body($request);
            $email = $this->email($body['email'] ?? null);
            $account = DB::table('users')->whereRaw('lower(email) = ?', [$email])->first();
            if ($account && ! (int) ($account->is_active ?? 1)) {
                $tenant = DB::table('tenants')->where('id', $account->tenant_id)->first();
                if ($tenant && $tenant->status === 'active') {
                    $this->sendActivationCode($account);
                }
            }

            return $this->json(['ok' => true]);
        }

        // Forgot password (public: no session yet). The response is
        // always the same, so the endpoint never reveals whether an
        // email is registered. A code is only emailed for an active
        // account on an active tenant: inactive accounts must
        // activate first, and suspended companies cannot reset.
        if ($method === 'POST' && $path === '/api/password/forgot') {
            $body = $this->body($request);
            $email = $this->email($body['email'] ?? null);
            $account = DB::table('users')->whereRaw('lower(email) = ?', [$email])->first();
            if ($account && (int) ($account->is_active ?? 1)) {
                $tenant = DB::table('tenants')->where('id', $account->tenant_id)->first();
                if ($tenant && $tenant->status === 'active') {
                    try {
                        $this->sendActivationCode($account, 'reset');
                    } catch (ApiFail $e) {
                        // Already logged by sendActivationCode. Keep
                        // the generic response so nothing leaks about
                        // the account or the mail setup; the code from
                        // any earlier send is still valid.
                    }
                }
            }

            return $this->json(['ok' => true, 'message' => 'If an account exists for this email, a reset code was sent to it.']);
        }

        // Reset password with the emailed code (public: no session
        // yet). Reuses the activation-code rules: latest unused
        // code, 15-minute expiry, max 5 wrong attempts, single use.
        if ($method === 'POST' && $path === '/api/password/reset') {
            $body = $this->body($request);
            $email = $this->email($body['email'] ?? null);
            $code = preg_replace('/\D/', '', (string) ($body['code'] ?? ''));
            $newPassword = $this->password($body['password'] ?? null);
            $account = DB::table('users')->whereRaw('lower(email) = ?', [$email])->first();
            if (! $account) {
                throw new ApiFail('Invalid or expired code.', 401);
            }
            $tenant = DB::table('tenants')->where('id', $account->tenant_id)->first();
            if (! $tenant || $tenant->status !== 'active') {
                throw new ApiFail('This company is suspended. Contact Softix.', 401);
            }
            if (! (int) ($account->is_active ?? 1)) {
                throw new ApiFail('This account is not activated yet. Activate it first.', 409);
            }
            $this->verifyActivationCode($account, $code);
            DB::table('users')->where('id', $account->id)->update(['password_hash' => Hash::make($newPassword)]);
            DB::table('activation_codes')->where('user_id', $account->id)->delete();
            // A reset also clears any login lockout, so the user can
            // sign in with the new password right away.
            DB::table('login_limits')->where('key', hash('sha256', self::PLATFORM.':login:'.strtolower($email)))->delete();

            return $this->json(['ok' => true, 'message' => 'Password changed. Please sign in.']);
        }

        if (! $user) {
            throw new ApiFail('Please sign in.', 401);
        }

        if ($method === 'POST' && $path === '/api/logout') {
            DB::table('sessions')->where('token_hash', $session->token_hash)->delete();

            return $this->json(['ok' => true], 200, $this->cookie('', true));
        }

        if ($method === 'GET' && $path === '/api/tenants') {
            $this->superAdmin($user);
            $rows = [];
            foreach (DB::table('tenants')->orderBy('created_at')->get() as $tenant) {
                $tenantConfig = DB::table('configuration')->where('tenant_id', $tenant->id)->first();
                $rows[] = [
                    'id' => $tenant->id,
                    'name' => $tenant->name,
                    'code' => $tenant->code,
                    'status' => $tenant->status,
                    'centreName' => $tenantConfig->center_name ?? $tenant->name,
                    'users' => DB::table('users')->where('tenant_id', $tenant->id)->count(),
                    'tickets' => DB::table('tickets')->where('tenant_id', $tenant->id)->count(),
                    'createdAt' => $tenant->created_at,
                ];
            }

            return $this->json(['tenants' => $rows]);
        }

        if ($method === 'POST' && $path === '/api/tenants') {
            $this->superAdmin($user);
            $body = $this->body($request);
            $name = $this->text($body['name'] ?? null, 'Company name', 100, true);
            $code = strtolower(trim((string) ($body['code'] ?? '')));
            if (! preg_match('/^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$/', $code)) {
                throw new ApiFail('Code must use lowercase letters, numbers and hyphens.');
            }
            if (DB::table('tenants')->where('code', $code)->exists()) {
                throw new ApiFail('Company code already exists.', 409);
            }
            $adminEmail = $this->email($body['adminEmail'] ?? null);
            if (DB::table('users')->whereRaw('lower(email) = ?', [$adminEmail])->exists()) {
                throw new ApiFail('Email already registered.', 409);
            }
            $tenantId = (string) Str::uuid();
            $adminId = (string) Str::uuid();
            $stamp = $this->stamp();
            $configId = (int) (DB::table('configuration')->max('id') ?? 0) + 1;
            DB::transaction(function () use ($name, $code, $tenantId, $adminId, $adminEmail, $body, $stamp, $configId) {
                DB::table('tenants')->insert([
                    'id' => $tenantId, 'name' => $name, 'code' => $code, 'status' => 'active', 'created_at' => $stamp,
                ]);
                DB::table('configuration')->insert([
                    'id' => $configId, 'tenant_id' => $tenantId, 'center_name' => $name, 'created_at' => $stamp, 'child_under' => 12,
                ]);
                DB::table('users')->insert([
                    'id' => $adminId, 'tenant_id' => $tenantId, 'username' => $adminEmail, 'email' => $adminEmail,
                    'password_hash' => Hash::make($this->password($body['adminPassword'] ?? null)),
                    'is_admin' => 1, 'is_super_admin' => 0, 'is_active' => 0, 'department' => 'Administration', 'created_at' => $stamp,
                ]);
            });
            $mailError = null;
            try {
                $this->sendActivationCode(DB::table('users')->where('id', $adminId)->first());
            } catch (ApiFail $e) {
                $mailError = $e->getMessage();
            }

            return $this->json([
                'tenant' => ['id' => $tenantId, 'name' => $name, 'code' => $code, 'status' => 'active', 'centreName' => $name, 'users' => 1, 'tickets' => 0, 'createdAt' => $stamp],
                'activationSent' => $mailError === null,
                'mailError' => $mailError,
            ], 201);
        }

        if (preg_match('#^/api/tenants/([^/]+)/status$#', $path, $tenantStatus) && $method === 'POST') {
            $this->superAdmin($user);
            $id = rawurldecode($tenantStatus[1]);
            $tenant = DB::table('tenants')->where('id', $id)->first();
            if (! $tenant) {
                throw new ApiFail('Company not found.', 404);
            }
            $body = $this->body($request);
            $status = $body['status'] ?? '';
            if (! in_array($status, ['active', 'suspended'], true)) {
                throw new ApiFail('Invalid status.');
            }
            if ($status === 'suspended' && DB::table('users')->where('tenant_id', $id)->where('is_super_admin', 1)->exists()) {
                throw new ApiFail('The platform company cannot be suspended.', 409);
            }
            DB::table('tenants')->where('id', $id)->update(['status' => $status]);

            return $this->json(['ok' => true]);
        }

        if ($method === 'GET' && $path === '/api/data') {
            return $this->json($this->data($request, $config, $user));
        }

        if ($method === 'GET' && $path === '/api/reports') {
            return $this->reportsResponse($request, $config, $user);
        }

        if ($method === 'POST' && $path === '/api/tickets') {
            if (! $user->is_admin && $user->department !== 'Front desk') {
                throw new ApiFail('Front desk access is required to register a visitor.', 403);
            }

            return $this->createTicket($request, $config, $user);
        }

        if (preg_match('#^/api/tickets/([^/]+)/(scan|complete)$#', $path, $action) && $method === 'POST') {
            return $this->ticketAction(rawurldecode($action[1]), $action[2], $config, $user);
        }

        if ($method === 'POST' && $path === '/api/users') {
            $this->admin($user);
            $body = $this->body($request);
            $email = $this->email($body['email'] ?? null);
            if (DB::table('users')->whereRaw('lower(email) = ?', [$email])->exists()) {
                throw new ApiFail('Email already registered.', 409);
            }
            $id = (string) Str::uuid();
            $department = $this->text($body['department'] ?? null, 'Desk', 100, true);
            DB::table('users')->insert([
                'id' => $id, 'tenant_id' => $user->tenant_id, 'username' => $email, 'email' => $email,
                'password_hash' => Hash::make($this->password($body['password'] ?? null)),
                'is_admin' => 0, 'is_super_admin' => 0, 'is_active' => 0, 'department' => $department, 'created_at' => $this->stamp(),
            ]);
            $mailError = null;
            try {
                $this->sendActivationCode(DB::table('users')->where('id', $id)->first());
            } catch (ApiFail $e) {
                $mailError = $e->getMessage();
            }

            return $this->json(['user' => ['id' => $id, 'username' => $email, 'email' => $email, 'isAdmin' => false, 'isActive' => false, 'department' => $department], 'activationSent' => $mailError === null, 'mailError' => $mailError], 201);
        }

        if (preg_match('#^/api/users/([^/]+)/password$#', $path, $pw) && $method === 'POST') {
            $this->admin($user);
            $id = rawurldecode($pw[1]);
            $body = $this->body($request);
            if (! DB::table('users')->where('id', $id)->where('tenant_id', $user->tenant_id)->exists()) {
                throw new ApiFail('User not found.', 404);
            }
            DB::transaction(function () use ($id, $body, $user) {
                DB::table('users')->where('id', $id)->where('tenant_id', $user->tenant_id)->update(['password_hash' => Hash::make($this->password($body['password'] ?? null))]);
                DB::table('sessions')->where('user_id', $id)->delete();
            });

            return $this->json(['ok' => true, 'signInAgain' => $id === $user->id]);
        }

        if ($method === 'POST' && $path === '/api/services') {
            $this->frontOrAdmin($user);
            $body = $this->body($request);
            $name = $this->text($body['name'] ?? null, 'Service name', 80, true);
            if (DB::table('services')->where('tenant_id', $user->tenant_id)->whereRaw('lower(name) = lower(?)', [$name])->exists()) {
                throw new ApiFail('Service already exists.', 409);
            }
            $id = (string) Str::uuid();
            DB::table('services')->insert(['id' => $id, 'tenant_id' => $user->tenant_id, 'name' => $name]);

            return $this->json(['id' => $id, 'name' => $name], 201);
        }

        if ($method === 'POST' && $path === '/api/subcategories') {
            $this->frontOrAdmin($user);
            $body = $this->body($request);
            $name = $this->text($body['name'] ?? null, 'Subcategory', 100, true);
            $sid = $this->text($body['serviceId'] ?? null, 'Service', 100, true);
            if (! DB::table('services')->where('id', $sid)->where('tenant_id', $user->tenant_id)->exists()) {
                throw new ApiFail('Service not found.', 404);
            }
            if (DB::table('subcategories')->where('service_id', $sid)->whereRaw('lower(name) = lower(?)', [$name])->exists()) {
                throw new ApiFail('Subcategory already exists.', 409);
            }
            $id = (string) Str::uuid();
            DB::table('subcategories')->insert(['id' => $id, 'tenant_id' => $user->tenant_id, 'service_id' => $sid, 'name' => $name]);

            return $this->json(['id' => $id, 'name' => $name, 'serviceId' => $sid], 201);
        }

        if ($method === 'POST' && $path === '/api/config') {
            $this->admin($user);
            $body = $this->body($request);
            $child = $this->integer($body['childUnder'] ?? null, 'child age threshold', 1, 25);
            if ($child === null) {
                throw new ApiFail('Child age limit is required.');
            }
            DB::table('configuration')->where('tenant_id', $user->tenant_id)->update(['child_under' => $child]);

            return $this->json(['config' => $this->configPublic(DB::table('configuration')->where('tenant_id', $user->tenant_id)->first())]);
        }

        throw new ApiFail('Endpoint not found.', 404);
    }

    // ------------------------------------------------------------------
    // Phase 1 reports — pure calculation helpers.
    //
    // These are public static so they can be unit-tested without a
    // database. They only use strtotime()/arithmetic on the UTC ISO
    // timestamps stored on tickets; no MySQL/SQLite date functions.
    //
    // Time definitions (used everywhere in the reports):
    //   waiting    = first_scanned_at - created_at   (QR generation to first scan)
    //   processing = completed_at - first_scanned_at (first scan to completion)
    //   total      = completed_at - created_at       (QR generation to completion)
    // For every completed ticket that was scanned, waiting + processing
    // equals total exactly, because both are differences of the same
    // three timestamps. All values are whole seconds.
    // ------------------------------------------------------------------

    public static function splitTimes(?string $createdAt, ?string $firstScannedAt, ?string $completedAt): array
    {
        $created = $createdAt ? strtotime($createdAt) : false;
        $scanned = $firstScannedAt ? strtotime($firstScannedAt) : false;
        $completed = $completedAt ? strtotime($completedAt) : false;

        return [
            'waiting' => ($created !== false && $scanned !== false) ? max(0, $scanned - $created) : null,
            'processing' => ($scanned !== false && $completed !== false) ? max(0, $completed - $scanned) : null,
            'total' => ($created !== false && $completed !== false) ? max(0, $completed - $created) : null,
        ];
    }

    public static function medianSeconds(array $values): ?float
    {
        $values = array_values(array_filter($values, fn ($v) => $v !== null));
        $count = count($values);
        if ($count === 0) {
            return null;
        }
        sort($values, SORT_NUMERIC);
        $mid = intdiv($count, 2);

        return $count % 2 === 1 ? (float) $values[$mid] : round(($values[$mid - 1] + $values[$mid]) / 2, 1);
    }

    public static function completionRate(int $completed, int $received): ?float
    {
        if ($received <= 0) {
            return null;
        }

        return round($completed / $received * 100, 1);
    }

    public static function pendingAgeDays(string $createdAt, ?int $now = null): int
    {
        $created = strtotime($createdAt);
        if ($created === false) {
            return 0;
        }
        $diff = ($now ?? time()) - $created;

        return $diff <= 0 ? 0 : (int) floor($diff / 86400);
    }

    // Pending age bands (spec default, decision 4): same day, 1 day,
    // 2-3 days, over 3 days. $days is whole days since creation.
    public static function ageBand(int $days): string
    {
        if ($days <= 0) {
            return 'same_day';
        }
        if ($days === 1) {
            return 'one_day';
        }
        if ($days <= 3) {
            return 'two_to_three_days';
        }

        return 'over_three_days';
    }

    public static function ageBandLabel(string $band): string
    {
        return [
            'same_day' => 'Same day',
            'one_day' => '1 day',
            'two_to_three_days' => '2–3 days',
            'over_three_days' => 'Over 3 days',
        ][$band] ?? $band;
    }

    private static function timeStats(array $values): array
    {
        $values = array_values(array_filter($values, fn ($v) => $v !== null));

        return [
            'avg' => $values === [] ? null : round(array_sum($values) / count($values), 1),
            'median' => self::medianSeconds($values),
            'max' => $values === [] ? null : (int) max($values),
        ];
    }

    private static function karachiDate(string $iso): string
    {
        return (new \DateTimeImmutable($iso))->setTimezone(new \DateTimeZone('Asia/Karachi'))->format('Y-m-d');
    }

    private static function karachiTime(string $iso): string
    {
        return (new \DateTimeImmutable($iso))->setTimezone(new \DateTimeZone('Asia/Karachi'))->format('H:i');
    }

    private static function ticketId(object $ticket): string
    {
        return 'FC-'.str_pad((string) $ticket->number, 5, '0', STR_PAD_LEFT);
    }

    // ------------------------------------------------------------------
    // Phase 1 reports (GET /api/reports).
    //
    // Reconciliation rules (acceptance tests in the spec):
    // - Report 1 totals use the same created_at period filter and the
    //   same service filter as data(), so for a single date the totals
    //   row equals the existing Summary total exactly.
    // - Report 4 age bands sum to total pending, by construction: every
    //   open ticket falls in exactly one band.
    // - Report 3 waiting + processing = total on every completed ticket
    //   that was scanned (see splitTimes()).
    // - Report 1 "pending" counts tickets received in the period that
    //   are still Open. Report 4 / HQ "pending" counts ALL open tickets
    //   created on or before the end of the period (the live backlog,
    //   including tickets carried forward from before the period).
    // Multi-tenant note: the HQ report rolls up only this tenant's
    // single centre (one centre row plus a roll-up row). The payload
    // is centres[] so further centres can be added later without
    // changing its shape. No cross-tenant HQ reporting in this phase.
    // SLA note: no target times exist in the system yet, so Report 3
    // has no "% within target" column. The payload carries
    // slaTargetSet=false and a note; add a target per service later and
    // the column can be computed from the same splitTimes() values.
    // ------------------------------------------------------------------

    private function reportsResponse(Request $request, object $config, object $user): Response
    {
        $data = $this->reportsData($request, $config, $user);
        if ((string) $request->query('format', '') === 'csv') {
            return $this->reportsCsv($data);
        }

        return $this->json($data);
    }

    private function reportsData(Request $request, object $config, object $user): array
    {
        $period = $this->period($request);
        $day = now('Asia/Karachi')->toDateString();
        $from = (string) $request->query('from', $day);
        $to = (string) $request->query('to', $from);
        $serviceId = (string) $request->query('service', '');
        $report = strtolower((string) $request->query('report', 'all'));
        if (! in_array($report, ['daily', 'turnaround', 'pending', 'hq', 'all'], true)) {
            throw new ApiFail('Unknown report.');
        }
        $format = (string) $request->query('format', '');
        if ($format !== '' && $format !== 'csv') {
            throw new ApiFail('Unknown format.');
        }

        $services = DB::select('SELECT * FROM services WHERE tenant_id = ? ORDER BY name', [$user->tenant_id]);
        $serviceNames = [];
        foreach ($services as $service) {
            $serviceNames[$service->id] = $service->name;
        }
        if ($serviceId !== '' && ! isset($serviceNames[$serviceId])) {
            throw new ApiFail('Service not found.', 404);
        }
        $subNames = [];
        foreach (DB::select('SELECT * FROM subcategories WHERE tenant_id = ?', [$user->tenant_id]) as $sub) {
            $subNames[$sub->id] = $sub->name;
        }
        $userDepartments = [];
        foreach (DB::select('SELECT id, department FROM users WHERE tenant_id = ?', [$user->tenant_id]) as $account) {
            $userDepartments[$account->id] = $account->department;
        }

        $where = 't.tenant_id = ? AND t.created_at >= ? AND t.created_at < ?'.($serviceId !== '' ? ' AND t.service_id = ?' : '');
        $args = [$user->tenant_id, $period['start'], $period['end'], ...($serviceId !== '' ? [$serviceId] : [])];
        $periodRows = DB::select($this->selectTicket()." WHERE {$where} ORDER BY t.created_at ASC", $args);
        $openWhere = "t.tenant_id = ? AND t.status = 'Open' AND t.created_at < ?".($serviceId !== '' ? ' AND t.service_id = ?' : '');
        $openArgs = [$user->tenant_id, $period['end'], ...($serviceId !== '' ? [$serviceId] : [])];
        $openRows = DB::select($this->selectTicket()." WHERE {$openWhere} ORDER BY t.created_at ASC", $openArgs);

        $now = time();
        $centreName = $config->center_name ?? 'Citizen Desk';
        $data = [
            'meta' => [
                'from' => $from,
                'to' => $to,
                'service' => $serviceId,
                'serviceName' => $serviceId !== '' ? ($serviceNames[$serviceId] ?? null) : null,
                'generatedAt' => now('Asia/Karachi')->format('Y-m-d H:i'),
                'centreName' => $centreName,
                'report' => $report,
                'slaTargetSet' => false,
            ],
        ];

        if ($report === 'all' || $report === 'daily') {
            $data['daily'] = $this->dailyReport($periodRows, $from, $to);
        }
        if ($report === 'all' || $report === 'turnaround') {
            $data['turnaround'] = $this->turnaroundReport($periodRows, $serviceNames, $subNames, $userDepartments, $serviceId);
        }
        if ($report === 'all' || $report === 'pending') {
            $data['pending'] = $this->pendingReport($openRows, $services, $serviceId, $now);
        }
        if ($report === 'all' || $report === 'hq') {
            $data['hq'] = $this->hqReport($periodRows, $openRows, $centreName, $now);
        }

        return $data;
    }

    // Report 1 — Daily Operations: one row per date in the range.
    // received = tickets created that date; completed = of those, now
    // Closed; pending = of those, still Open.
    private function dailyReport(array $rows, string $from, string $to): array
    {
        $byDate = [];
        foreach ($rows as $ticket) {
            $byDate[self::karachiDate($ticket->created_at)][] = $ticket;
        }
        $list = [];
        $totReceived = 0;
        $totCompleted = 0;
        $totPending = 0;
        $date = new \DateTimeImmutable($from);
        $end = new \DateTimeImmutable($to);
        while ($date <= $end) {
            $key = $date->format('Y-m-d');
            $dayRows = $byDate[$key] ?? [];
            $received = count($dayRows);
            $completed = 0;
            foreach ($dayRows as $ticket) {
                if ($ticket->status === 'Closed') {
                    $completed++;
                }
            }
            $pending = $received - $completed;
            $list[] = [
                'date' => $key,
                'received' => $received,
                'completed' => $completed,
                'pending' => $pending,
                'completionRate' => self::completionRate($completed, $received),
            ];
            $totReceived += $received;
            $totCompleted += $completed;
            $totPending += $pending;
            $date = $date->modify('+1 day');
        }

        return [
            'rows' => $list,
            'totals' => [
                'received' => $totReceived,
                'completed' => $totCompleted,
                'pending' => $totPending,
                'completionRate' => self::completionRate($totCompleted, $totReceived),
            ],
        ];
    }

    // Report 3 — Turnaround Time / SLA, for completed tickets created
    // in the period. No "% within target": no SLA targets exist yet.
    private function turnaroundReport(array $rows, array $serviceNames, array $subNames, array $userDepartments, string $serviceId): array
    {
        $completed = array_values(array_filter($rows, fn ($t) => $t->status === 'Closed' && $t->completed_at !== null));
        $byService = [];
        $byDesk = [];
        foreach ($serviceNames as $id => $name) {
            if ($serviceId !== '' && $id !== $serviceId) {
                continue;
            }
            $byService[$id] = ['serviceId' => $id, 'service' => $name, 'count' => 0, 'waiting' => [], 'processing' => [], 'total' => []];
        }
        $slowest = [];
        foreach ($completed as $ticket) {
            $split = self::splitTimes($ticket->created_at, $ticket->first_scanned_at, $ticket->completed_at);
            $desk = ($ticket->completed_by !== null && isset($userDepartments[$ticket->completed_by]) && $userDepartments[$ticket->completed_by] !== null && $userDepartments[$ticket->completed_by] !== '')
                ? $userDepartments[$ticket->completed_by]
                : ($serviceNames[$ticket->service_id] ?? '—');
            if (! isset($byService[$ticket->service_id])) {
                $byService[$ticket->service_id] = ['serviceId' => $ticket->service_id, 'service' => $serviceNames[$ticket->service_id] ?? '—', 'count' => 0, 'waiting' => [], 'processing' => [], 'total' => []];
            }
            if (! isset($byDesk[$desk])) {
                $byDesk[$desk] = ['desk' => $desk, 'count' => 0, 'waiting' => [], 'processing' => [], 'total' => []];
            }
            $byService[$ticket->service_id]['count']++;
            $byDesk[$desk]['count']++;
            foreach (['waiting', 'processing', 'total'] as $key) {
                if ($split[$key] !== null) {
                    $byService[$ticket->service_id][$key][] = $split[$key];
                    $byDesk[$desk][$key][] = $split[$key];
                }
            }
            $slowest[] = [
                'id' => self::ticketId($ticket),
                'name' => $ticket->name,
                'service' => $serviceNames[$ticket->service_id] ?? '—',
                'sub' => $ticket->subcategory_id !== null ? ($subNames[$ticket->subcategory_id] ?? '') : '',
                'desk' => $desk,
                'date' => self::karachiDate($ticket->created_at),
                'waiting' => $split['waiting'],
                'processing' => $split['processing'],
                'total' => $split['total'],
            ];
        }
        $summarise = function (array $group): array {
            return [
                ...array_diff_key($group, ['waiting' => 0, 'processing' => 0, 'total' => 0]),
                'waiting' => self::timeStats($group['waiting']),
                'processing' => self::timeStats($group['processing']),
                'total' => self::timeStats($group['total']),
                'withinTarget' => null,
            ];
        };
        usort($slowest, fn ($a, $b) => ($b['total'] ?? 0) <=> ($a['total'] ?? 0));

        return [
            'slaTarget' => null,
            'slaTargetSet' => false,
            'note' => 'SLA target not set yet — set a target per service to show % within target.',
            'byService' => array_values(array_map($summarise, $byService)),
            'byDesk' => array_values(array_map($summarise, $byDesk)),
            'slowest' => array_slice($slowest, 0, 20),
        ];
    }

    // Report 4 — Pending & Aging: all open tickets created on or before
    // the end of the period (the live backlog), oldest first. The desk
    // for an open ticket is the service desk that must clear it.
    private function pendingReport(array $openRows, array $services, string $serviceId, int $now): array
    {
        $bands = ['same_day' => 0, 'one_day' => 0, 'two_to_three_days' => 0, 'over_three_days' => 0];
        $byService = [];
        foreach ($services as $service) {
            if ($serviceId !== '' && $service->id !== $serviceId) {
                continue;
            }
            $byService[$service->id] = ['serviceId' => $service->id, 'service' => $service->name, 'same_day' => 0, 'one_day' => 0, 'two_to_three_days' => 0, 'over_three_days' => 0, 'total' => 0];
        }
        $open = [];
        foreach ($openRows as $ticket) {
            $ageSeconds = max(0, $now - (strtotime($ticket->created_at) ?: $now));
            $days = self::pendingAgeDays($ticket->created_at, $now);
            $band = self::ageBand($days);
            $bands[$band]++;
            if (! isset($byService[$ticket->service_id])) {
                $byService[$ticket->service_id] = ['serviceId' => $ticket->service_id, 'service' => $ticket->service_name, 'same_day' => 0, 'one_day' => 0, 'two_to_three_days' => 0, 'over_three_days' => 0, 'total' => 0];
            }
            $byService[$ticket->service_id][$band]++;
            $byService[$ticket->service_id]['total']++;
            $open[] = [
                'id' => self::ticketId($ticket),
                'name' => $ticket->name,
                'service' => $ticket->service_name,
                'sub' => $ticket->subcategory_name ?? '',
                'desk' => $ticket->service_name,
                'date' => self::karachiDate($ticket->created_at),
                'time' => self::karachiTime($ticket->created_at),
                'ageDays' => $days,
                'ageHours' => round($ageSeconds / 3600, 1),
                'ageLabel' => $days >= 1 ? $days.' day'.($days === 1 ? '' : 's') : round($ageSeconds / 3600, 1).' hours',
            ];
        }
        $byDesk = array_values(array_map(fn ($row) => [
            'desk' => $row['service'],
            'same_day' => $row['same_day'],
            'one_day' => $row['one_day'],
            'two_to_three_days' => $row['two_to_three_days'],
            'over_three_days' => $row['over_three_days'],
            'total' => $row['total'],
        ], $byService));

        return [
            'asOf' => now('Asia/Karachi')->format('Y-m-d H:i'),
            'bands' => [...$bands, 'total' => count($openRows)],
            'byService' => array_values($byService),
            'byDesk' => $byDesk,
            'open' => $open,
        ];
    }

    // Report 9 — Multi-Centre HQ. Single centre today: one row for the
    // configured centre plus a roll-up row with the same figures.
    // Pending here is the live backlog (all open tickets created on or
    // before the end of the period), the same total as Report 4.
    private function hqReport(array $periodRows, array $openRows, string $centreName, int $now): array
    {
        $received = count($periodRows);
        $completedRows = array_values(array_filter($periodRows, fn ($t) => $t->status === 'Closed' && $t->completed_at !== null));
        $completed = 0;
        foreach ($periodRows as $ticket) {
            if ($ticket->status === 'Closed') {
                $completed++;
            }
        }
        $totals = [];
        foreach ($completedRows as $ticket) {
            $totals[] = self::splitTimes($ticket->created_at, $ticket->first_scanned_at, $ticket->completed_at)['total'];
        }
        $oldest = null;
        foreach ($openRows as $ticket) {
            $days = self::pendingAgeDays($ticket->created_at, $now);
            $oldest = $oldest === null ? $days : max($oldest, $days);
        }
        $centre = [
            'centre' => $centreName,
            'received' => $received,
            'completed' => $completed,
            'pending' => count($openRows),
            'completionRate' => self::completionRate($completed, $received),
            'medianTotal' => self::medianSeconds($totals),
            'oldestPendingDays' => $oldest,
        ];
        $centres = [$centre];
        usort($centres, fn ($a, $b) => $b['pending'] <=> $a['pending']);

        return [
            'singleCentreOnly' => true,
            'note' => 'Single centre only — this company’s centre is the whole HQ view.',
            'centres' => $centres,
            'totals' => $centre,
        ];
    }

    // CSV export for /api/reports?format=csv. Excel-compatible (plain
    // CSV opened by Excel). Every export carries the filters used and
    // the generation time in its header rows, and its totals match the
    // on-screen report because both are built from the same payload.
    private function reportsCsv(array $data): Response
    {
        $meta = $data['meta'];
        $report = $meta['report'];
        $stream = fopen('php://temp', 'r+');
        $row = function (array $values) use ($stream) {
            fputcsv($stream, $values);
        };
        $dur = fn ($value) => $value === null ? '' : (string) $value;
        $rate = fn ($value) => $value === null ? '' : (string) $value;
        $row(['Citizen Desk — Analysis reports']);
        $row(['Centre', $meta['centreName']]);
        $row(['Period', $meta['from'].' to '.$meta['to']]);
        $row(['Service', $meta['serviceName'] ?? 'All services']);
        $row(['Report', $report === 'all' ? 'All Phase 1 reports' : $report]);
        $row(['Generated (Asia/Karachi)', $meta['generatedAt']]);
        $row([]);
        if (($report === 'all' || $report === 'daily') && isset($data['daily'])) {
            $row(['Daily Operations']);
            $row(['Date', 'Received', 'Completed', 'Pending', 'Completion rate %']);
            foreach ($data['daily']['rows'] as $r) {
                $row([$r['date'], $r['received'], $r['completed'], $r['pending'], $rate($r['completionRate'])]);
            }
            $t = $data['daily']['totals'];
            $row(['Total', $t['received'], $t['completed'], $t['pending'], $rate($t['completionRate'])]);
            $row([]);
        }
        if (($report === 'all' || $report === 'turnaround') && isset($data['turnaround'])) {
            $turn = $data['turnaround'];
            $row(['Turnaround / SLA']);
            $row([$turn['note']]);
            $row(['By service']);
            $row(['Service', 'Completed', 'Waiting avg (s)', 'Waiting median (s)', 'Waiting max (s)', 'Processing avg (s)', 'Processing median (s)', 'Processing max (s)', 'Total avg (s)', 'Total median (s)', 'Total max (s)']);
            foreach ($turn['byService'] as $r) {
                $row([$r['service'], $r['count'], $dur($r['waiting']['avg']), $dur($r['waiting']['median']), $dur($r['waiting']['max']), $dur($r['processing']['avg']), $dur($r['processing']['median']), $dur($r['processing']['max']), $dur($r['total']['avg']), $dur($r['total']['median']), $dur($r['total']['max'])]);
            }
            $row(['By desk']);
            $row(['Desk', 'Completed', 'Waiting avg (s)', 'Waiting median (s)', 'Waiting max (s)', 'Processing avg (s)', 'Processing median (s)', 'Processing max (s)', 'Total avg (s)', 'Total median (s)', 'Total max (s)']);
            foreach ($turn['byDesk'] as $r) {
                $row([$r['desk'], $r['count'], $dur($r['waiting']['avg']), $dur($r['waiting']['median']), $dur($r['waiting']['max']), $dur($r['processing']['avg']), $dur($r['processing']['median']), $dur($r['processing']['max']), $dur($r['total']['avg']), $dur($r['total']['median']), $dur($r['total']['max'])]);
            }
            $row(['Slowest tickets']);
            $row(['Ticket', 'Name', 'Service', 'Desk', 'Waiting (s)', 'Processing (s)', 'Total (s)']);
            foreach ($turn['slowest'] as $r) {
                $row([$r['id'], $r['name'], $r['service'], $r['desk'], $dur($r['waiting']), $dur($r['processing']), $dur($r['total'])]);
            }
            $row([]);
        }
        if (($report === 'all' || $report === 'pending') && isset($data['pending'])) {
            $pend = $data['pending'];
            $row(['Pending & Aging']);
            $row(['As of (Asia/Karachi)', $pend['asOf']]);
            $row(['Age bands by service']);
            $row(['Service', 'Same day', '1 day', '2-3 days', 'Over 3 days', 'Total']);
            foreach ($pend['byService'] as $r) {
                $row([$r['service'], $r['same_day'], $r['one_day'], $r['two_to_three_days'], $r['over_three_days'], $r['total']]);
            }
            $b = $pend['bands'];
            $row(['Total', $b['same_day'], $b['one_day'], $b['two_to_three_days'], $b['over_three_days'], $b['total']]);
            $row(['Open tickets — oldest first']);
            $row(['Ticket', 'Name', 'Service', 'Subcategory', 'Desk', 'Created date', 'Created time', 'Age (days)', 'Age (hours)']);
            foreach ($pend['open'] as $r) {
                $row([$r['id'], $r['name'], $r['service'], $r['sub'], $r['desk'], $r['date'], $r['time'], $r['ageDays'], $r['ageHours']]);
            }
            $row([]);
        }
        if (($report === 'all' || $report === 'hq') && isset($data['hq'])) {
            $hq = $data['hq'];
            $row(['Multi-Centre HQ']);
            $row([$hq['note']]);
            $row(['Centre', 'Received', 'Completed', 'Pending', 'Completion rate %', 'Median total (s)', 'Oldest pending (days)']);
            foreach ($hq['centres'] as $r) {
                $row([$r['centre'], $r['received'], $r['completed'], $r['pending'], $rate($r['completionRate']), $dur($r['medianTotal']), $r['oldestPendingDays'] === null ? '' : (string) $r['oldestPendingDays']]);
            }
            $t = $hq['totals'];
            $row(['Total', $t['received'], $t['completed'], $t['pending'], $rate($t['completionRate']), $dur($t['medianTotal']), $t['oldestPendingDays'] === null ? '' : (string) $t['oldestPendingDays']]);
            $row([]);
        }
        rewind($stream);
        $csv = stream_get_contents($stream);
        fclose($stream);
        $filename = 'facilitation-reports-'.$report.'-'.$meta['from'].'-to-'.$meta['to'].'.csv';

        return response($csv === false ? '' : $csv, 200, [
            'Content-Type' => 'text/csv; charset=utf-8',
            'Content-Disposition' => 'attachment; filename="'.$filename.'"',
            'Cache-Control' => 'no-store',
            'X-Content-Type-Options' => 'nosniff',
        ]);
    }

    private function data(Request $request, object $config, object $user): array
    {
        $period = $this->period($request);
        $service = (string) $request->query('service', '');
        $page = $this->integer($request->query('page', 1), 'page', 1, 100000) ?? 1;
        $pageSize = 50;
        $where = 't.tenant_id = ? AND t.created_at >= ? AND t.created_at < ?'.($service !== '' ? ' AND t.service_id = ?' : '');
        $args = [$user->tenant_id, $period['start'], $period['end'], ...($service !== '' ? [$service] : [])];
        $services = DB::select('SELECT * FROM services WHERE tenant_id = ? ORDER BY name', [$user->tenant_id]);
        $subs = DB::select('SELECT * FROM subcategories WHERE tenant_id = ? ORDER BY name', [$user->tenant_id]);
        $rows = DB::select($this->selectTicket()." WHERE {$where} ORDER BY t.number DESC LIMIT ? OFFSET ?", [...$args, $pageSize, ($page - 1) * $pageSize]);
        $start = 't.created_at';
        $agg = 'COUNT(*) total, SUM(CASE WHEN t.gender = \'Male\' THEN 1 ELSE 0 END) male, SUM(CASE WHEN t.gender = \'Female\' THEN 1 ELSE 0 END) female, SUM(CASE WHEN t.age IS NOT NULL AND t.age < ? THEN 1 ELSE 0 END) children, '.$this->avgResponseSecondsSql($start);
        $summary = DB::selectOne("SELECT {$agg} FROM tickets t WHERE {$where}", [$config->child_under ?? -1, ...$args]);
        $groups = DB::select("SELECT t.service_id, {$agg} FROM tickets t WHERE {$where} GROUP BY t.service_id", [$config->child_under ?? -1, ...$args]);
        if ($config->child_under === null) {
            $summary->children = null;
            foreach ($groups as $group) {
                $group->children = null;
            }
        } else {
            $summary->children = $summary->children ?: 0;
        }
        $mappedServices = array_map(function ($serviceRow) use ($subs) {
            $serviceRow->sub = array_values(array_filter($subs, fn ($sub) => $sub->service_id === $serviceRow->id));

            return $serviceRow;
        }, $services);

        return [
            'config' => $this->configPublic($config),
            'user' => $this->publicUser($user),
            'services' => $mappedServices,
            'tickets' => array_map(fn ($ticket) => $this->ticketPublic($ticket, $config), $rows),
            'summary' => $summary,
            'groups' => $groups,
            'page' => $page,
            'pageSize' => $pageSize,
            'total' => $summary->total,
            'users' => $user->is_admin ? array_map(fn ($row) => $this->publicUser($row), DB::select('SELECT id, username, email, is_admin, is_super_admin, is_active, department, tenant_id FROM users WHERE tenant_id = ? ORDER BY username', [$user->tenant_id])) : [],
        ];
    }

    private function createTicket(Request $request, object $config, object $user): Response
    {
        $body = $this->body($request);
        $name = $this->text($body['name'] ?? null, 'Full name', 120, true);
        $cnic = $this->text($body['cnic'] ?? null, 'CNIC', 20, true);
        $mobile = $this->text($body['mobile'] ?? null, 'Mobile number', 30);
        $father = $this->text($body['father'] ?? null, 'Father / Husband name', 120);
        $description = $this->text($body['description'] ?? null, 'Description', 2000);
        $age = $this->integer($body['age'] ?? null, 'age', 0, 150);
        $gender = $this->text($body['gender'] ?? null, 'Gender', 20);
        if ($gender && ! in_array($gender, ['Male', 'Female'], true)) {
            throw new ApiFail('Invalid gender.');
        }
        $sid = $this->text($body['serviceId'] ?? null, 'Service', 100, true);
        $sub = $this->text($body['subcategoryId'] ?? null, 'Subcategory', 100);
        $key = $this->text($body['requestKey'] ?? null, 'Request reference', 100, true);
        if (! DB::table('services')->where('id', $sid)->where('tenant_id', $user->tenant_id)->exists()) {
            throw new ApiFail('Select an available service.');
        }
        if (DB::table('subcategories')->where('service_id', $sid)->count() && ! $sub) {
            throw new ApiFail('Select a subcategory.');
        }
        if ($sub && ! DB::table('subcategories')->where('id', $sub)->where('service_id', $sid)->exists()) {
            throw new ApiFail('Invalid subcategory.');
        }
        $old = DB::selectOne($this->selectTicket().' WHERE t.request_key = ? AND t.tenant_id = ?', [$key, $user->tenant_id]);
        if ($old) {
            if ($old->created_by !== $user->id) {
                throw new ApiFail('Request reference already used.', 409);
            }

            return $this->json(['ticket' => $this->ticketPublic($old, $config)]);
        }
        $id = (string) Str::uuid();
        DB::table('tickets')->insert([
            'id' => $id, 'tenant_id' => $user->tenant_id, 'request_key' => $key, 'name' => $name, 'cnic' => $cnic, 'mobile' => $mobile, 'father' => $father,
            'gender' => $gender, 'age' => $age, 'description' => $description, 'service_id' => $sid,
            'subcategory_id' => $sub, 'created_at' => $this->stamp(), 'created_by' => $user->id,
        ]);

        return $this->json(['ticket' => $this->ticketPublic(DB::selectOne($this->selectTicket().' WHERE t.id = ? AND t.tenant_id = ?', [$id, $user->tenant_id]), $config)], 201);
    }

    private function ticketAction(string $key, string $action, object $config, object $user): Response
    {
        $ticket = $this->findTicket($key, $user->tenant_id);
        if (! $ticket) {
            throw new ApiFail('Ticket not found. Scan the slip QR again, or type the ticket number like FC-00022.', 404);
        }
        $warning = $this->deskWarning($user, $ticket);
        if ($warning && $action === 'complete') {
            throw new ApiFail($warning, 403);
        }
        if ($action === 'scan' && $ticket->status === 'Open' && ! $warning) {
            DB::update("UPDATE tickets SET first_scanned_at = COALESCE(first_scanned_at, ?) WHERE id = ? AND tenant_id = ? AND status = 'Open'", [$this->stamp(), $ticket->id, $user->tenant_id]);
        }
        if ($action === 'complete') {
            if ($ticket->status === 'Closed') {
                return $this->json(['ticket' => $this->ticketPublic($ticket, $config), 'alreadyClosed' => true]);
            }
            if (! $ticket->first_scanned_at) {
                throw new ApiFail('Scan the ticket before completing it.', 409);
            }
            DB::update("UPDATE tickets SET status = 'Closed', completed_at = ?, completed_by = ? WHERE id = ? AND tenant_id = ? AND status = 'Open'", [$this->stamp(), $user->id, $ticket->id, $user->tenant_id]);
        }

        return $this->json(['ticket' => $this->ticketPublic(DB::selectOne($this->selectTicket().' WHERE t.id = ? AND t.tenant_id = ?', [$ticket->id, $user->tenant_id]), $config), 'warning' => $warning]);
    }

    private function selectTicket(): string
    {
        return 'SELECT t.*, s.name service_name, c.name subcategory_name FROM tickets t JOIN services s ON s.id = t.service_id AND s.tenant_id = t.tenant_id LEFT JOIN subcategories c ON c.id = t.subcategory_id AND c.tenant_id = t.tenant_id';
    }

    private function session(Request $request): ?object
    {
        $raw = null;
        if (preg_match('/(?:^|;\\s*)fc_session=([^;]+)/', (string) $request->headers->get('Cookie'), $match)) {
            $raw = urldecode($match[1]);
        }
        if (! $raw) {
            return null;
        }
        DB::table('sessions')->where('expires_at', '<', (int) (microtime(true) * 1000))->delete();

        return DB::selectOne(
            'SELECT s.*, u.username, u.email, u.is_admin, u.is_super_admin, u.is_active, u.department, t.name AS tenant_name FROM sessions s JOIN users u ON u.id = s.user_id JOIN tenants t ON t.id = s.tenant_id WHERE token_hash = ? AND platform_id = ? AND expires_at > ? AND t.status = ? AND u.tenant_id = s.tenant_id',
            [hash('sha256', $raw), self::PLATFORM, (int) (microtime(true) * 1000), 'active']
        );
    }

    private function createSession(object $user): Response
    {
        $raw = (string) Str::uuid().(string) Str::uuid();
        $csrf = (string) Str::uuid();
        DB::table('sessions')->where('expires_at', '<', (int) (microtime(true) * 1000))->delete();
        DB::table('sessions')->insert([
            'token_hash' => hash('sha256', $raw),
            'user_id' => $user->id,
            'tenant_id' => $user->tenant_id,
            'platform_id' => self::PLATFORM,
            'csrf' => $csrf,
            'expires_at' => (int) (microtime(true) * 1000) + 28800000,
        ]);

        return $this->json([
            'user' => $this->publicUser($user),
            'csrf' => $csrf,
            'config' => $this->configPublic(DB::table('configuration')->where('tenant_id', $user->tenant_id)->first()),
        ], 200, $this->cookie($raw));
    }

    private function cookie(string $raw, bool $expire = false): array
    {
        $max = $expire ? 0 : 28800;

        return ['Set-Cookie' => "fc_session={$raw}; Path=/; HttpOnly; SameSite=Strict; Max-Age={$max}"];
    }

    private function body(Request $request): array
    {
        $raw = $request->getContent();
        if (strlen($raw) > 20000) {
            throw new ApiFail('Request too large.', 413);
        }
        $decoded = json_decode($raw === '' ? '{}' : $raw, true);
        if (! is_array($decoded)) {
            throw new ApiFail('Invalid request body.');
        }

        return $decoded;
    }

    private function text(mixed $value, string $label, int $max, bool $required = false): ?string
    {
        if ($value === null || $value === '') {
            if ($required) {
                throw new ApiFail($label.' is required.');
            }

            return null;
        }
        if (! is_string($value)) {
            throw new ApiFail('Invalid '.$label);
        }
        $value = trim($value);
        if ($required && $value === '') {
            throw new ApiFail($label.' is required.');
        }
        if (strlen($value) > $max) {
            throw new ApiFail($label.' is too long.');
        }

        return $value === '' ? null : $value;
    }

    private function password(mixed $value): string
    {
        if (! is_string($value) || strlen($value) < 8 || strlen($value) > 128) {
            throw new ApiFail('Use a password between 8 and 128 characters.');
        }

        return $value;
    }

    private function username(mixed $value): string
    {
        $value = strtolower((string) $this->text($value, 'Username', 64, true));
        if (! preg_match('/^[a-z0-9._-]+$/', $value)) {
            throw new ApiFail('Use letters, numbers, dots, underscores or hyphens for username.');
        }

        return $value;
    }

    private function integer(mixed $value, string $label, int $min, int $max): ?int
    {
        if ($value === null || $value === '') {
            return null;
        }
        if (is_string($value) && preg_match('/^-?\d+$/', $value)) {
            $value = (int) $value;
        }
        if (! is_int($value) || $value < $min || $value > $max) {
            throw new ApiFail('Invalid '.$label);
        }

        return $value;
    }

    private function period(Request $request): array
    {
        $day = now('Asia/Karachi')->toDateString();
        $from = $request->query('from', $day);
        $to = $request->query('to', $from);
        foreach ([$from, $to] as $value) {
            $parsed = \DateTimeImmutable::createFromFormat('!Y-m-d', (string) $value);
            if (! $parsed || $parsed->format('Y-m-d') !== $value) {
                throw new ApiFail('Select valid dates.');
            }
        }
        if ($from > $to) {
            throw new ApiFail('End date must be on or after start date.');
        }

        return [
            'start' => (new \DateTimeImmutable($from.'T00:00:00+05:00'))->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d\TH:i:s.v\Z'),
            'end' => (new \DateTimeImmutable($to.'T00:00:00+05:00'))->modify('+1 day')->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d\TH:i:s.v\Z'),
        ];
    }

    private function stamp(): string
    {
        return now('UTC')->format('Y-m-d\TH:i:s.v\Z');
    }

    private function mysqlIsoTextColumn(string $column): string
    {
        return "STR_TO_DATE(REPLACE(REPLACE({$column}, 'T', ' '), 'Z', ''), '%Y-%m-%d %H:%i:%s.%f')";
    }

    private function avgResponseSecondsSql(string $startColumn): string
    {
        if (DB::connection()->getDriverName() === 'mysql') {
            $started = $this->mysqlIsoTextColumn($startColumn);
            $completed = $this->mysqlIsoTextColumn('t.completed_at');

            return "AVG(CASE WHEN t.completed_at IS NOT NULL AND {$startColumn} IS NOT NULL THEN TIMESTAMPDIFF(SECOND, {$started}, {$completed}) END) response";
        }

        return "AVG(CASE WHEN t.completed_at IS NOT NULL AND {$startColumn} IS NOT NULL THEN (julianday(t.completed_at) - julianday({$startColumn})) * 86400 END) response";
    }

    private function publicUser(?object $user): ?array
    {
        if (! $user) {
            return null;
        }

        return [
            'id' => $user->id,
            'username' => $user->username,
            'email' => $user->email ?? null,
            'isAdmin' => (bool) $user->is_admin,
            'isSuperAdmin' => (bool) ($user->is_super_admin ?? 0),
            'isActive' => (bool) ($user->is_active ?? 1),
            'department' => $user->department,
            'tenantId' => $user->tenant_id ?? null,
            'tenantName' => $user->tenant_name ?? null,
        ];
    }

    private function configPublic(?object $config): ?array
    {
        if (! $config) {
            return null;
        }

        return [
            'centerName' => $config->center_name,
            'responseBasis' => $config->response_basis,
            'childUnder' => $config->child_under,
            'tenantId' => $config->tenant_id ?? null,
        ];
    }

    private function ticketPublic(object $ticket, ?object $config): array
    {
        $start = $ticket->created_at;
        $response = $ticket->completed_at && $start ? max(0, (int) round((strtotime($ticket->completed_at) - strtotime($start)))) : null;
        $created = new \DateTimeImmutable($ticket->created_at);

        return [
            'key' => $ticket->id,
            'id' => 'FC-'.str_pad((string) $ticket->number, 5, '0', STR_PAD_LEFT),
            'name' => $ticket->name,
            'cnic' => $ticket->cnic ?? null,
            'mobile' => $ticket->mobile,
            'father' => $ticket->father,
            'gender' => $ticket->gender,
            'age' => $ticket->age,
            'description' => $ticket->description,
            'service' => $ticket->service_name,
            'serviceId' => $ticket->service_id,
            'sub' => $ticket->subcategory_name ?? '',
            'subcategoryId' => $ticket->subcategory_id,
            'status' => $ticket->status,
            'date' => $created->setTimezone(new \DateTimeZone('Asia/Karachi'))->format('Y-m-d'),
            'time' => $created->setTimezone(new \DateTimeZone('Asia/Karachi'))->format('H:i'),
            'createdAt' => $ticket->created_at,
            'firstScannedAt' => $ticket->first_scanned_at,
            'completedAt' => $ticket->completed_at,
            'response' => $response,
            'child' => $config?->child_under !== null && $ticket->age !== null ? $ticket->age < $config->child_under : null,
        ];
    }

    private function findTicket(string $key, string $tenantId): ?object
    {
        $key = trim(preg_replace('/\s+/', '', $key) ?? '');
        if (preg_match('/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/', $key, $match)) {
            return DB::selectOne($this->selectTicket().' WHERE lower(t.id) = ? AND t.tenant_id = ?', [strtolower($match[0]), $tenantId]);
        }
        if (preg_match('/FC-?(\d{1,6})/i', $key, $match)) {
            return DB::selectOne($this->selectTicket().' WHERE t.number = ? AND t.tenant_id = ?', [(int) $match[1], $tenantId]);
        }

        return DB::selectOne($this->selectTicket().' WHERE lower(t.id) = ? AND t.tenant_id = ?', [strtolower($key), $tenantId]);
    }

    private function deskWarning(object $user, object $ticket): ?string
    {
        if ($user->is_admin || $user->department === 'Front desk' || $user->department === $ticket->service_name) {
            return null;
        }

        return 'This slip is for '.$ticket->service_name.'. Your desk is '.$user->department.'.';
    }

    private function frontOrAdmin(object $user): void
    {
        if ($user->is_admin || $user->is_super_admin || $user->department === 'Front desk') {
            return;
        }
        throw new ApiFail('Front desk or administrator access is required.', 403);
    }

    private function admin(object $user): void
    {
        if (! $user->is_admin && ! $user->is_super_admin) {
            throw new ApiFail('Administrator access required.', 403);
        }
    }

    private function superAdmin(object $user): void
    {
        if (! $user->is_super_admin) {
            throw new ApiFail('Platform super-admin access required.', 403);
        }
    }

    private function email(mixed $value): string
    {
        $value = strtolower((string) $this->text($value, 'Email', 120, true));
        if (! filter_var($value, FILTER_VALIDATE_EMAIL)) {
            throw new ApiFail('Enter a valid email.');
        }

        return $value;
    }

    private function tenantCode(string $name): string
    {
        $code = strtolower(trim((string) preg_replace('/[^a-z0-9]+/i', '-', $name), '-'));
        $base = substr($code === '' ? 'centre' : $code, 0, 40);
        $code = $base;
        $n = 2;
        while (DB::table('tenants')->where('code', $code)->exists()) {
            $code = $base.'-'.$n++;
        }

        return $code;
    }

    // Email OTP codes: 6-digit code, hashed in storage, single
    // use, 15-minute expiry, max 5 wrong attempts, resend at most
    // once a minute. Mail uses Laravel's mailer — the live .env must
    // have MAIL_MAILER, MAIL_HOST, MAIL_PORT, MAIL_USERNAME,
    // MAIL_PASSWORD, MAIL_ENCRYPTION, MAIL_FROM_ADDRESS (and
    // MAIL_FROM_NAME) set, or no email can be sent. $kind is
    // 'activation' for new users or 'reset' for a forgotten
    // password; only the email wording changes.
    private function sendActivationCode(object $account, string $kind = 'activation'): void
    {
        $now = (int) (microtime(true) * 1000);
        $last = DB::table('activation_codes')->where('user_id', $account->id)->orderBy('created_at', 'desc')->first();
        if ($last && $last->used_at === null && $last->expires_at > $now) {
            $createdMs = (int) (strtotime($last->created_at) * 1000);
            if ($now - $createdMs < 60000) {
                throw new ApiFail('A code was just sent. Wait a minute before requesting another.', 429);
            }
        }
        $code = (string) random_int(100000, 999999);
        DB::table('activation_codes')->where('user_id', $account->id)->whereNull('used_at')->update(['used_at' => $now]);
        DB::table('activation_codes')->insert([
            'id' => (string) Str::uuid(),
            'user_id' => $account->id,
            'code_hash' => Hash::make($code),
            'expires_at' => $now + 900000,
            'attempts' => 0,
            'used_at' => null,
            'created_at' => $this->stamp(),
        ]);
        $isReset = $kind === 'reset';
        $subject = $isReset ? 'Your Citizen Desk password reset code' : 'Your Citizen Desk activation code';
        $body = $isReset
            ? "Your Citizen Desk password reset code is: {$code}\n\nIt expires in 15 minutes and can be used once. If you did not request a password reset, ignore this email."
            : "Your Citizen Desk activation code is: {$code}\n\nIt expires in 15 minutes and can be used once. If you did not expect this email, ignore it.";
        try {
            Mail::raw($body, function ($message) use ($account, $subject) {
                $message->to($account->email)->subject($subject);
            });
        } catch (\Throwable $e) {
            report($e);
            throw new ApiFail($isReset ? 'The reset email could not be sent. Check the mail settings on the server and try again.' : 'The activation email could not be sent. Check the mail settings on the server and try resending the code.', 500);
        }
    }

    private function verifyActivationCode(object $account, string $code): void
    {
        if (strlen($code) !== 6) {
            throw new ApiFail('Invalid or expired code.', 401);
        }
        $now = (int) (microtime(true) * 1000);
        $row = DB::table('activation_codes')->where('user_id', $account->id)->whereNull('used_at')->orderBy('created_at', 'desc')->first();
        if (! $row || $row->expires_at < $now) {
            throw new ApiFail('Invalid or expired code.', 401);
        }
        if ((int) $row->attempts >= 5) {
            DB::table('activation_codes')->where('id', $row->id)->update(['used_at' => $now]);
            throw new ApiFail('Too many wrong attempts. Request a new code.', 401);
        }
        if (! Hash::check($code, $row->code_hash)) {
            DB::table('activation_codes')->where('id', $row->id)->increment('attempts');
            throw new ApiFail('Invalid or expired code.', 401);
        }
        DB::table('activation_codes')->where('id', $row->id)->update(['used_at' => $now]);
    }

    private function json(mixed $body, int $status = 200, array $headers = []): Response
    {
        return response()->json($body, $status, [
            'Cache-Control' => 'no-store',
            'X-Content-Type-Options' => 'nosniff',
            ...$headers,
        ]);
    }
}

class ApiFail extends \RuntimeException
{
    public function __construct(string $message, public int $status = 400, public ?string $errorCode = null)
    {
        parent::__construct($message);
    }
}
