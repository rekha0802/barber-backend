<?php

namespace App\Http\Controllers\Api;

use App\Http\Controllers\Controller;
use App\Models\User;
use Google_Client;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Str;

class AuthController extends Controller
{
    public function register(Request $request)
    {
        $data = $request->validate([
            'name' => ['required', 'string', 'max:255'],
            'email' => ['required', 'email', 'max:255', 'unique:users,email'],
            'password' => ['required', 'string', 'min:6', 'confirmed'],
            'phone' => ['nullable', 'string', 'max:30'],
        ]);

        $user = User::create([
            'name' => $data['name'],
            'email' => $data['email'],
            'phone' => $data['phone'] ?? null,
            'role' => 'user',
            'password' => Hash::make($data['password']),
            'is_active' => true,
        ]);

        $token = $user->createToken('api')->plainTextToken;

        return response()->json([
            'token' => $token,
            'user' => $user,
        ]);
    }

    public function login(Request $request)
    {
        $data = $request->validate([
            'email' => ['required', 'email'],
            'password' => ['required', 'string'],
        ]);

        $user = User::where('email', $data['email'])->first();

        if (! $user || ! Hash::check($data['password'], $user->password)) {
            return response()->json(['message' => 'Email atau password salah.'], 422);
        }

        if (! $user->is_active) {
            return response()->json(['message' => 'Akun diblokir.'], 403);
        }

        $token = $user->createToken('api')->plainTextToken;

        return response()->json([
            'token' => $token,
            'user' => $user,
        ]);
    }

    public function google(Request $request)
    {
        $data = $request->validate([
            'token' => ['nullable', 'string'],
            'credential' => ['nullable', 'string'],
        ]);

        $googleToken = $data['credential'] ?? $data['token'] ?? null;

        if (! $googleToken) {
            return response()->json(['message' => 'Token Google tidak ditemukan.'], 422);
        }

        $clientId = config('services.google.client_id') ?: env('GOOGLE_CLIENT_ID');

        if (! $clientId) {
            return response()->json(['message' => 'Google Client ID belum dikonfigurasi.'], 500);
        }

        $client = new Google_Client([
            'client_id' => $clientId,
        ]);

        $payload = $client->verifyIdToken($googleToken);

        if (! $payload) {
            return response()->json([
                'message' => 'Token Google tidak valid atau sudah kadaluarsa.',
                'client_id_backend' => $clientId,
                'token_payload' => $this->decodeJwtWithoutVerify($googleToken),
            ], 422);
        }

        $email = $payload['email'] ?? null;

        if (! $email) {
            return response()->json(['message' => 'Email Google tidak ditemukan.'], 422);
        }

        $user = User::where('email', $email)->first();

        if (! $user) {
            return response()->json([
                'message' => 'Akun belum terdaftar. Silakan register dulu.',
                'code' => 'NEED_REGISTER',
            ], 409);
        }

        if (! $user->email_verified_at) {
            $user->forceFill([
                'email_verified_at' => now(),
            ])->save();
        }

        if (! $user->is_active) {
            return response()->json(['message' => 'Akun diblokir.'], 403);
        }

        $token = $user->createToken('api')->plainTextToken;

        return response()->json([
            'token' => $token,
            'user' => $user,
        ]);
    }

    public function googleRegister(Request $request)
    {
        $data = $request->validate([
            'token' => ['nullable', 'string'],
            'credential' => ['nullable', 'string'],
        ]);

        $googleToken = $data['credential'] ?? $data['token'] ?? null;

        if (! $googleToken) {
            return response()->json(['message' => 'Token Google tidak ditemukan.'], 422);
        }

        $clientId = config('services.google.client_id') ?: env('GOOGLE_CLIENT_ID');

        if (! $clientId) {
            return response()->json(['message' => 'Google Client ID belum dikonfigurasi.'], 500);
        }

        $client = new Google_Client([
            'client_id' => $clientId,
        ]);

        $payload = $client->verifyIdToken($googleToken);

        if (! $payload) {
            return response()->json([
                'message' => 'Token Google tidak valid.',
                'client_id_backend' => $clientId,
                'token_payload' => $this->decodeJwtWithoutVerify($googleToken),
            ], 422);
        }

        $email = $payload['email'] ?? null;
        $name = $payload['name'] ?? ($payload['given_name'] ?? 'Google User');

        if (! $email) {
            return response()->json(['message' => 'Email Google tidak ditemukan.'], 422);
        }

        if (User::where('email', $email)->exists()) {
            return response()->json([
                'message' => 'Email sudah terdaftar. Silakan login.',
                'code' => 'ALREADY_REGISTERED',
            ], 409);
        }

        $user = User::create([
            'name' => $name,
            'email' => $email,
            'role' => 'user',
            'password' => Hash::make(Str::random(40)),
            'email_verified_at' => now(),
            'is_active' => true,
        ]);

        $token = $user->createToken('api')->plainTextToken;

        return response()->json([
            'token' => $token,
            'user' => $user,
        ], 201);
    }

    public function logout(Request $request)
    {
        $user = $request->user();

        if ($user) {
            $user->currentAccessToken()?->delete();
        }

        return response()->json(['message' => 'Berhasil keluar']);
    }

    public function me(Request $request)
    {
        return response()->json($request->user());
    }

    public function forgotPassword(Request $request)
    {
        $data = $request->validate([
            'email' => ['required', 'email'],
        ]);

        $status = Password::sendResetLink([
            'email' => $data['email'],
        ]);

        return response()->json([
            'message' => __($status),
        ], $status === Password::RESET_LINK_SENT ? 200 : 422);
    }

    public function resetPassword(Request $request)
    {
        $data = $request->validate([
            'token' => ['required', 'string'],
            'email' => ['required', 'email'],
            'password' => ['required', 'string', 'min:6'],
        ]);

        $status = Password::reset(
            [
                'email' => $data['email'],
                'password' => $data['password'],
                'password_confirmation' => $data['password'],
                'token' => $data['token'],
            ],
            function (User $user, string $password) {
                $user->forceFill([
                    'password' => Hash::make($password),
                ])->save();
            }
        );

        return response()->json([
            'message' => __($status),
        ], $status === Password::PASSWORD_RESET ? 200 : 422);
    }

    public function resendVerification(Request $request)
    {
        $user = $request->user();

        if (! $user) {
            return response()->json(['message' => 'Tidak terotentikasi.'], 401);
        }

        $token = Str::random(64);

        DB::table('email_verification_tokens')->insert([
            'email' => $user->email,
            'token' => $token,
            'expires_at' => now()->addHours(24),
            'created_at' => now(),
            'updated_at' => now(),
        ]);

        return response()->json([
            'message' => 'Token verifikasi berhasil dibuat',
            'token' => $token,
        ]);
    }

    public function verifyEmail(Request $request)
    {
        $data = $request->validate([
            'token' => ['required', 'string'],
            'email' => ['required', 'email'],
        ]);

        $row = DB::table('email_verification_tokens')
            ->where('email', $data['email'])
            ->where('token', $data['token'])
            ->first();

        if (! $row) {
            return response()->json(['message' => 'Token verifikasi tidak valid.'], 422);
        }

        if ($row->expires_at && now()->greaterThan($row->expires_at)) {
            return response()->json(['message' => 'Token verifikasi sudah kadaluarsa.'], 422);
        }

        $user = User::where('email', $data['email'])->first();

        if (! $user) {
            return response()->json(['message' => 'User tidak ditemukan.'], 404);
        }

        $user->forceFill([
            'email_verified_at' => now(),
        ])->save();

        DB::table('email_verification_tokens')
            ->where('id', $row->id)
            ->delete();

        return response()->json(['message' => 'Email berhasil diverifikasi']);
    }

    private function decodeJwtWithoutVerify(string $jwt): array
    {
        $parts = explode('.', $jwt);

        if (count($parts) < 2) {
            return [];
        }

        $payload = $parts[1];
        $payload .= str_repeat('=', (4 - strlen($payload) % 4) % 4);

        $json = base64_decode(strtr($payload, '-_', '+/')) ?: '';
        $data = json_decode($json, true);

        return is_array($data) ? $data : [];
    }
}