<?php

use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Response;
use Illuminate\Support\Facades\File;

Route::get('/', function () {
    return view('welcome');
});

Route::get('/storage/{path}', function ($path) {

    $file = storage_path('app/public/' . $path);

    if (!File::exists($file)) {
        abort(404);
    }

    return Response::file($file);

})->where('path', '.*');