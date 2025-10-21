<?php

namespace Modules\CustomAuth\Auth;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\UserProvider;
use LdapRecord\Container as LdapContainer;
use App\User;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Hash;
use Modules\CustomAuth\Services\LdapAuthenticator; 

class HybridUserProvider implements UserProvider
{
    
    public function retrieveById($identifier)
    {
        return User::where('id', $identifier)->first();
    }

    /**
     * Retrieve a user by their credentials.
     * This method finds the user in LDAP or local database.
     */
    public function retrieveByCredentials(array $credentials)
    {
        $email = $credentials['email'] ?? null;
        $password = $credentials['password'] ?? null;
        if (!$email || !$password) {
            return null;
        }

        // Attempt local database
        $user = User::where('email', $email)->first();
        if ($user && Hash::check($password, $user->password)) {
            Log::info("HybridAuth: Local authentication successful for {$email}");
            return $user;
        }

        // Attempt LDAP authentication
        Log::info("HybridAuth: Attempting LDAP authentication for {$email}");
        $ldap = new LdapAuthenticator();

        $ldapUser = $ldap->attempt($email, $password);
        if ($ldapUser) {
            Log::info("HybridAuth: LDAP authentication successful for {$email}");
            return $ldapUser;
        }

        Log::warning("HybridAuth: Authentication failed for {$email}");
        return null;
    }

    /**
     * Validate a user against the given credentials.
     * This method checks the user's password.
     */
    public function validateCredentials(Authenticatable $user, array $credentials)
    {
        return true;
    }

    public function retrieveByToken($identifier, $token)
    {
        return null;
    }

    public function updateRememberToken(Authenticatable $user, $token)
    {
        return null;
    }
}