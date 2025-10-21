<?php

namespace Modules\CustomAuth\Providers;

use Illuminate\Support\ServiceProvider;
use Illuminate\Support\Facades\Auth;
use Illuminate\Auth\SessionGuard;
use Modules\CustomAuth\Auth\HybridUserProvider;

class CustomAuthServiceProvider extends ServiceProvider
{
    /**
     * Register the module's services.
     * This is the magic step to avoid editing config/auth.php.
     */
    public function register()
    {
        // We dynamically change the auth configuration in memory.
        config([
            'auth.guards.web.provider' => 'hybrid',
            'auth.providers.hybrid' => [
                'driver' => 'hybrid',
            ],
        ]);
    }

    /**
     * Boot the authentication services.
     * This is where you put the logic from AuthServiceProvider.
     */
    public function boot()
    {
        Auth::provider('hybrid', function ($app, array $config) {
            return new HybridUserProvider();
        });

        // Auth::extend('hybrid', function ($app, $name, array $config) {
        //     $provider = $app['auth']->createUserProvider($config['provider']);
        //     $guard = new SessionGuard($name, $provider, $app['session.store']);
        //     $guard->setRequest($app->refresh('request', $guard, 'setRequest'));
        //     return $guard;
        // });
    }
}