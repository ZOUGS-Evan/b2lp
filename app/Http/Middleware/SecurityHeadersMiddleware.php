<?php 
    namespace App\Http\Middleware; 

    use Closure; 
    use Illuminate\Http\Request; 

    class SecurityHeadersMiddleware 
    { 
        public function handle(Request $request, Closure $next) 
            { 
                $response = $next($request); 

                $csp = implode('; ', [ 
                    "default-src 'none'", 
                    "script-src 'self'", 
                    "connect-src 'self'", 
                    "img-src 'self' data:", 
                    "style-src 'self' 'unsafe-inline'", 
                    "font-src 'self'", 
                    "frame-ancestors 'none'", 
                    "base-uri 'self'", 
                    "form-action 'self'", 
                ]); 
                
                $response->headers->set('Content-Security-Policy', $csp); 

                $response->headers->set('X-Content-Type-Options', 'nosniff'); 
                $response->headers->set('X-Frame-Options', 'DENY'); 
                $response->headers->set('X-XSS-Protection', '1; mode=block'); 
                $response->headers->set('Referrer-Policy', 'strict-origin-when-cross-origin'); 
                $response->headers->set('Permissions-Policy', 'geolocation=(), microphone=(), camera=()'); 
                
                return $response; 
            } 
} 