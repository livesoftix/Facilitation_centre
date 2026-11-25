<?php

use App\Http\Controllers\CenterApiController;
use Illuminate\Support\Facades\Route;

Route::get('/', function () {
    return response()->file(public_path('index.html'));
});

Route::any('/api/{path?}', [CenterApiController::class, 'handle'])->where('path', '.*');
