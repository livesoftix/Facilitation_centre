<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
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
            return $this->json(['error' => $e->getMessage()], $e->status);
        } catch (\Throwable $e) {
            report($e);

            return $this->json(['error' => 'The request could not be completed. Please try again.'], 500);
        }
    }

    private function dispatch(Request $request, string $path): Response
    {
        $method = $request->method();
        $config = DB::table('configuration')->where('id', 1)->first();
        $session = $this->session($request);
        $user = $session ? (object) [
            'id' => $session->user_id,
            'username' => $session->username,
            'is_admin' => $session->is_admin,
            'department' => $session->department,
        ] : null;

        if ($method === 'GET' && $path === '/api/status') {
            return $this->json([
                'configured' => (bool) $config,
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
            if ($config) {
                throw new ApiFail('Center already configured.', 409);
            }
            $body = $this->body($request);
            $name = $this->username($body['username'] ?? null);
            $center = $this->text($body['centerName'] ?? null, 'Center name', 100, true);
            $id = (string) Str::uuid();
            $stamp = $this->stamp();
            try {
                DB::transaction(function () use ($center, $stamp, $id, $name, $body) {
                    DB::table('configuration')->insert([
                        'id' => 1, 'center_name' => $center, 'created_at' => $stamp,
                    ]);
                    DB::table('users')->insert([
                        'id' => $id, 'username' => $name,
                        'password_hash' => Hash::make($this->password($body['password'] ?? null)),
                        'is_admin' => 1, 'department' => 'Administration', 'email' => null, 'created_at' => $stamp,
                    ]);
                    DB::table('configuration')->where('id', 1)->update(['child_under' => 12]);
                    foreach (['NADRA', 'Passport', 'Police'] as $service) {
                        DB::table('services')->insert(['id' => (string) Str::uuid(), 'name' => $service]);
                    }
                });
            } catch (\Throwable $e) {
                if (DB::table('configuration')->where('id', 1)->exists()) {
                    throw new ApiFail('Setup already complete. Please sign in.', 409);
                }
                throw $e;
            }

            return $this->createSession((object) ['id' => $id, 'username' => $name, 'is_admin' => 1, 'department' => 'Administration']);
        }

        if ($method === 'POST' && $path === '/api/login') {
            if (! $config) {
                throw new ApiFail('Complete the initial setup first.', 409);
            }
            $body = $this->body($request);
            $name = $this->username($body['username'] ?? null);
            $password = is_string($body['password'] ?? null) ? $body['password'] : '';
            if (strlen($password) > 128) {
                throw new ApiFail('Invalid username or password.', 401);
            }
            $key = hash('sha256', self::PLATFORM.':'.$name);
            $time = (int) (microtime(true) * 1000);
            $row = DB::table('login_limits')->where('key', $key)->first();
            if (! $row || $row->reset_at < $time) {
                DB::table('login_limits')->updateOrInsert(['key' => $key], ['attempts' => 1, 'reset_at' => $time + 900000]);
            } else {
                DB::table('login_limits')->where('key', $key)->update(['attempts' => $row->attempts + 1]);
            }
            if (DB::table('login_limits')->where('key', $key)->value('attempts') > 10) {
                throw new ApiFail('Too many attempts. Try again in 15 minutes.', 429);
            }
            $account = DB::table('users')->where('username', $name)->first();
            if (! $account || ! Hash::check($password, $account->password_hash)) {
                throw new ApiFail('Invalid username or password.', 401);
            }
            DB::table('login_limits')->where('key', $key)->delete();

            return $this->createSession($account);
        }

        if (! $user) {
            throw new ApiFail('Please sign in.', 401);
        }

        if ($method === 'POST' && $path === '/api/logout') {
            DB::table('sessions')->where('token_hash', $session->token_hash)->delete();

            return $this->json(['ok' => true], 200, $this->cookie('', true));
        }

        if ($method === 'GET' && $path === '/api/data') {
            return $this->json($this->data($request, $config, $user));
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
            $name = $this->username($body['username'] ?? null);
            $email = strtolower((string) $this->text($body['email'] ?? null, 'Email', 120, true));
            if (! filter_var($email, FILTER_VALIDATE_EMAIL)) {
                throw new ApiFail('Enter a valid email.');
            }
            if (DB::table('users')->where('username', $name)->exists()) {
                throw new ApiFail('Username already exists.', 409);
            }
            if (DB::table('users')->whereRaw('lower(email) = ?', [$email])->exists()) {
                throw new ApiFail('Email already registered.', 409);
            }
            $id = (string) Str::uuid();
            $department = $this->text($body['department'] ?? null, 'Desk', 100, true);
            DB::table('users')->insert([
                'id' => $id, 'username' => $name, 'email' => $email,
                'password_hash' => Hash::make($this->password($body['password'] ?? null)),
                'is_admin' => 0, 'department' => $department, 'created_at' => $this->stamp(),
            ]);

            return $this->json(['user' => ['id' => $id, 'username' => $name, 'email' => $email, 'isAdmin' => false, 'department' => $department]], 201);
        }

        if (preg_match('#^/api/users/([^/]+)/password$#', $path, $pw) && $method === 'POST') {
            $this->admin($user);
            $id = rawurldecode($pw[1]);
            $body = $this->body($request);
            if (! DB::table('users')->where('id', $id)->exists()) {
                throw new ApiFail('User not found.', 404);
            }
            DB::transaction(function () use ($id, $body) {
                DB::table('users')->where('id', $id)->update(['password_hash' => Hash::make($this->password($body['password'] ?? null))]);
                DB::table('sessions')->where('user_id', $id)->delete();
            });

            return $this->json(['ok' => true, 'signInAgain' => $id === $user->id]);
        }

        if ($method === 'POST' && $path === '/api/services') {
            $this->frontOrAdmin($user);
            $body = $this->body($request);
            $name = $this->text($body['name'] ?? null, 'Service name', 80, true);
            if (DB::table('services')->whereRaw('lower(name) = lower(?)', [$name])->exists()) {
                throw new ApiFail('Service already exists.', 409);
            }
            $id = (string) Str::uuid();
            DB::table('services')->insert(['id' => $id, 'name' => $name]);

            return $this->json(['id' => $id, 'name' => $name], 201);
        }

        if ($method === 'POST' && $path === '/api/subcategories') {
            $this->frontOrAdmin($user);
            $body = $this->body($request);
            $name = $this->text($body['name'] ?? null, 'Subcategory', 100, true);
            $sid = $this->text($body['serviceId'] ?? null, 'Service', 100, true);
            if (! DB::table('services')->where('id', $sid)->exists()) {
                throw new ApiFail('Service not found.', 404);
            }
            if (DB::table('subcategories')->where('service_id', $sid)->whereRaw('lower(name) = lower(?)', [$name])->exists()) {
                throw new ApiFail('Subcategory already exists.', 409);
            }
            $id = (string) Str::uuid();
            DB::table('subcategories')->insert(['id' => $id, 'service_id' => $sid, 'name' => $name]);

            return $this->json(['id' => $id, 'name' => $name, 'serviceId' => $sid], 201);
        }

        if ($method === 'POST' && $path === '/api/config') {
            $this->admin($user);
            $body = $this->body($request);
            $child = $this->integer($body['childUnder'] ?? null, 'child age threshold', 1, 25);
            if ($child === null) {
                throw new ApiFail('Child age limit is required.');
            }
            DB::table('configuration')->where('id', 1)->update(['child_under' => $child]);

            return $this->json(['config' => $this->configPublic(DB::table('configuration')->where('id', 1)->first())]);
        }

        throw new ApiFail('Endpoint not found.', 404);
    }

    private function data(Request $request, object $config, object $user): array
    {
        $period = $this->period($request);
        $service = (string) $request->query('service', '');
        $page = $this->integer($request->query('page', 1), 'page', 1, 100000) ?? 1;
        $pageSize = 50;
        $where = 't.created_at >= ? AND t.created_at < ?'.($service !== '' ? ' AND t.service_id = ?' : '');
        $args = [$period['start'], $period['end'], ...($service !== '' ? [$service] : [])];
        $services = DB::select('SELECT * FROM services ORDER BY name');
        $subs = DB::select('SELECT * FROM subcategories ORDER BY name');
        $rows = DB::select($this->selectTicket()." WHERE {$where} ORDER BY t.number DESC LIMIT ? OFFSET ?", [...$args, $pageSize, ($page - 1) * $pageSize]);
        $start = 't.first_scanned_at';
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
            'users' => $user->is_admin ? array_map(fn ($row) => $this->publicUser($row), DB::select('SELECT id, username, email, is_admin, department FROM users ORDER BY username')) : [],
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
        if (! DB::table('services')->where('id', $sid)->exists()) {
            throw new ApiFail('Select an available service.');
        }
        if (DB::table('subcategories')->where('service_id', $sid)->count() && ! $sub) {
            throw new ApiFail('Select a subcategory.');
        }
        if ($sub && ! DB::table('subcategories')->where('id', $sub)->where('service_id', $sid)->exists()) {
            throw new ApiFail('Invalid subcategory.');
        }
        $old = DB::selectOne($this->selectTicket().' WHERE t.request_key = ?', [$key]);
        if ($old) {
            if ($old->created_by !== $user->id) {
                throw new ApiFail('Request reference already used.', 409);
            }

            return $this->json(['ticket' => $this->ticketPublic($old, $config)]);
        }
        $id = (string) Str::uuid();
        DB::table('tickets')->insert([
            'id' => $id, 'request_key' => $key, 'name' => $name, 'cnic' => $cnic, 'mobile' => $mobile, 'father' => $father,
            'gender' => $gender, 'age' => $age, 'description' => $description, 'service_id' => $sid,
            'subcategory_id' => $sub, 'created_at' => $this->stamp(), 'created_by' => $user->id,
        ]);

        return $this->json(['ticket' => $this->ticketPublic(DB::selectOne($this->selectTicket().' WHERE t.id = ?', [$id]), $config)], 201);
    }

    private function ticketAction(string $key, string $action, object $config, object $user): Response
    {
        $ticket = $this->findTicket($key);
        if (! $ticket) {
            throw new ApiFail('Ticket not found. Scan the slip QR again, or type the ticket number like FC-00022.', 404);
        }
        $warning = $this->deskWarning($user, $ticket);
        if ($warning && $action === 'complete') {
            throw new ApiFail($warning, 403);
        }
        if ($action === 'scan' && $ticket->status === 'Open' && ! $warning) {
            DB::update("UPDATE tickets SET first_scanned_at = COALESCE(first_scanned_at, ?) WHERE id = ? AND status = 'Open'", [$this->stamp(), $ticket->id]);
        }
        if ($action === 'complete') {
            if ($ticket->status === 'Closed') {
                return $this->json(['ticket' => $this->ticketPublic($ticket, $config), 'alreadyClosed' => true]);
            }
            if (! $ticket->first_scanned_at) {
                throw new ApiFail('Scan the ticket before completing it.', 409);
            }
            DB::update("UPDATE tickets SET status = 'Closed', completed_at = ?, completed_by = ? WHERE id = ? AND status = 'Open'", [$this->stamp(), $user->id, $ticket->id]);
        }

        return $this->json(['ticket' => $this->ticketPublic(DB::selectOne($this->selectTicket().' WHERE t.id = ?', [$ticket->id]), $config), 'warning' => $warning]);
    }

    private function selectTicket(): string
    {
        return 'SELECT t.*, s.name service_name, c.name subcategory_name FROM tickets t JOIN services s ON s.id = t.service_id LEFT JOIN subcategories c ON c.id = t.subcategory_id';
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
            'SELECT s.*, u.username, u.email, u.is_admin, u.department FROM sessions s JOIN users u ON u.id = s.user_id WHERE token_hash = ? AND platform_id = ? AND expires_at > ?',
            [hash('sha256', $raw), self::PLATFORM, (int) (microtime(true) * 1000)]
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
            'platform_id' => self::PLATFORM,
            'csrf' => $csrf,
            'expires_at' => (int) (microtime(true) * 1000) + 28800000,
        ]);

        return $this->json([
            'user' => $this->publicUser($user),
            'csrf' => $csrf,
            'config' => $this->configPublic(DB::table('configuration')->where('id', 1)->first()),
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
            'department' => $user->department,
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
        ];
    }

    private function ticketPublic(object $ticket, ?object $config): array
    {
        $start = $ticket->first_scanned_at;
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

    private function findTicket(string $key): ?object
    {
        $key = trim(preg_replace('/\s+/', '', $key) ?? '');
        if (preg_match('/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/', $key, $match)) {
            return DB::selectOne($this->selectTicket().' WHERE lower(t.id) = ?', [strtolower($match[0])]);
        }
        if (preg_match('/FC-?(\d{1,6})/i', $key, $match)) {
            return DB::selectOne($this->selectTicket().' WHERE t.number = ?', [(int) $match[1]]);
        }

        return DB::selectOne($this->selectTicket().' WHERE lower(t.id) = ?', [strtolower($key)]);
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
        if ($user->is_admin || $user->department === 'Front desk') {
            return;
        }
        throw new ApiFail('Front desk or administrator access is required.', 403);
    }

    private function admin(object $user): void
    {
        if (! $user->is_admin) {
            throw new ApiFail('Administrator access required.', 403);
        }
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
    public function __construct(string $message, public int $status = 400)
    {
        parent::__construct($message);
    }
}
